// Authenticated plug client adapted from tapo 0.13.0 (MIT), by Mihai Dinculescu.
// https://github.com/mihai-dinculescu/tapo
#include <mbedtls/ecp.h>  // Load Espressif's compatibility declarations before PSA headers.
#include "Tpap.h"

#include <HTTPClient.h>
#include <cJSON.h>
#include <esp_random.h>
#include <mbedtls/base64.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/private/pkcs5.h>
#include <math.h>
#include <memory>

extern "C" {
#include <mbedtls/constant_time.h>
}

namespace {

constexpr size_t pointSize = 65;
constexpr size_t hashSize = 32;
constexpr size_t tagSize = 16;
constexpr size_t responseLimit = 1536;

// The two fixed P-256 points from RFC 9383, in SEC1 compressed form.
constexpr char pointM[] = "02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f";
constexpr char pointN[] = "03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49";

template<size_t size> struct Secret {
  uint8_t data[size] = {};
  ~Secret() { mbedtls_platform_zeroize(data, size); }
};

struct Integer : mbedtls_mpi {
  Integer() { mbedtls_mpi_init(this); }
  ~Integer() { mbedtls_mpi_free(this); }
};

struct Point : mbedtls_ecp_point {
  Point() { mbedtls_ecp_point_init(this); }
  ~Point() { mbedtls_ecp_point_free(this); }
};

struct Group : mbedtls_ecp_group {
  Group() { mbedtls_ecp_group_init(this); }
  ~Group() { mbedtls_ecp_group_free(this); }
};

struct Proof {
  uint8_t share[pointSize] = {};
  Secret<hashSize> confirmation;
  Secret<hashSize> expectedDeviceConfirmation;
  Secret<hashSize> sharedKey;
};

using Json = std::unique_ptr<cJSON, decltype(&cJSON_Delete)>;

int randomBytes(void*, unsigned char* out, size_t length) {
  esp_fill_random(out, length);
  return 0;
}

int hexDigit(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  return -1;
}

bool unhex(const char* text, uint8_t* output, size_t size) {
  if (strlen(text) != 2 * size) return false;
  for (size_t index = 0; index < size; ++index) {
    int high = hexDigit(*text++);
    int low = hexDigit(*text++);
    if (high < 0 || low < 0) return false;
    output[index] = (high << 4) | low;
  }
  return true;
}

bool sha256(const uint8_t* input, size_t length, uint8_t* output) {
  size_t written = 0;
  return psa_hash_compute(PSA_ALG_SHA_256, input, length, output, hashSize, &written) == PSA_SUCCESS
      && written == hashSize;
}

bool hkdf(const uint8_t* secret, const char* salt, const char* info, uint8_t* output, size_t size) {
  psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
  bool ok = psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256)) == PSA_SUCCESS
      && psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT,
          reinterpret_cast<const uint8_t*>(salt), strlen(salt)) == PSA_SUCCESS
      && psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SECRET,
          secret, hashSize) == PSA_SUCCESS
      && psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_INFO,
          reinterpret_cast<const uint8_t*>(info), strlen(info)) == PSA_SUCCESS
      && psa_key_derivation_output_bytes(&operation, output, size) == PSA_SUCCESS;
  psa_key_derivation_abort(&operation);
  return ok;
}

bool hmac(const uint8_t* secret, const uint8_t* point, uint8_t* output) {
  constexpr auto algorithm = PSA_ALG_HMAC(PSA_ALG_SHA_256);
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_HMAC);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
  psa_set_key_algorithm(&attributes, algorithm);
  psa_key_id_t key = 0;
  size_t written = 0;
  bool ok = psa_import_key(&attributes, secret, hashSize, &key) == PSA_SUCCESS
      && psa_mac_compute(key, algorithm, point, pointSize, output, hashSize, &written) == PSA_SUCCESS
      && written == hashSize;
  if (key) psa_destroy_key(key);
  return ok;
}

bool writePoint(const Group& group, const Point& point, uint8_t* output) {
  size_t length = 0;
  return mbedtls_ecp_point_write_binary(&group, &point, MBEDTLS_ECP_PF_UNCOMPRESSED,
      &length, output, pointSize) == 0 && length == pointSize;
}

void appendTranscript(uint8_t*& position, const uint8_t* input, size_t length) {
  *position++ = length;
  for (size_t index = 1; index < 8; ++index) *position++ = 0;
  if (length) memcpy(position, input, length);
  position += length;
}

// The RFC 9383 prover uses Mbed TLS for point validation, multiplication and blinding.
bool prove(Group& group, const Integer& w0, const Integer& w1, const Integer& ephemeral,
           const uint8_t* context, size_t contextLength, const char* prover, const char* verifier,
           const uint8_t* deviceShare, size_t deviceShareLength, Proof& proof) {
  uint8_t mCompressed[33], nCompressed[33];
  Point m, n, peer, share, unmasked, z, v, scaledBase, scaledM, scaledN;
  Integer one, minusOne;
  if (!unhex(pointM, mCompressed, sizeof(mCompressed))
      || !unhex(pointN, nCompressed, sizeof(nCompressed))
      || mbedtls_ecp_point_read_binary(&group, &m, mCompressed, sizeof(mCompressed)) != 0
      || mbedtls_ecp_point_read_binary(&group, &n, nCompressed, sizeof(nCompressed)) != 0
      || mbedtls_ecp_point_read_binary(&group, &peer, deviceShare, deviceShareLength) != 0
      || mbedtls_ecp_check_pubkey(&group, &peer) != 0
      || mbedtls_mpi_lset(&one, 1) != 0 || mbedtls_mpi_lset(&minusOne, -1) != 0
      || mbedtls_ecp_mul(&group, &scaledBase, &ephemeral, &group.G, randomBytes, nullptr) != 0
      || mbedtls_ecp_mul(&group, &scaledM, &w0, &m, randomBytes, nullptr) != 0
      || mbedtls_ecp_mul(&group, &scaledN, &w0, &n, randomBytes, nullptr) != 0
      || mbedtls_ecp_muladd(&group, &share, &one, &scaledBase, &one, &scaledM) != 0
      || mbedtls_ecp_muladd(&group, &unmasked, &one, &peer, &minusOne, &scaledN) != 0
      || mbedtls_ecp_check_pubkey(&group, &unmasked) != 0
      || mbedtls_ecp_mul(&group, &z, &ephemeral, &unmasked, randomBytes, nullptr) != 0
      || mbedtls_ecp_mul(&group, &v, &w1, &unmasked, randomBytes, nullptr) != 0) return false;

  uint8_t mBytes[pointSize], nBytes[pointSize], peerBytes[pointSize];
  Secret<pointSize> zBytes, vBytes;
  Secret<hashSize> w0Bytes, mainKey;
  Secret<2 * hashSize> confirmationKeys;
  if (!writePoint(group, m, mBytes) || !writePoint(group, n, nBytes)
      || !writePoint(group, peer, peerBytes) || !writePoint(group, share, proof.share)
      || !writePoint(group, z, zBytes.data) || !writePoint(group, v, vBytes.data)
      || mbedtls_mpi_write_binary(&w0, w0Bytes.data, hashSize) != 0) return false;

  Secret<640> transcript;
  size_t proverLength = strlen(prover), verifierLength = strlen(verifier);
  if (contextLength + proverLength + verifierLength + 10 * 8 + 6 * pointSize + hashSize
      > sizeof(transcript.data)) return false;
  uint8_t* position = transcript.data;
  appendTranscript(position, context, contextLength);
  appendTranscript(position, reinterpret_cast<const uint8_t*>(prover), proverLength);
  appendTranscript(position, reinterpret_cast<const uint8_t*>(verifier), verifierLength);
  appendTranscript(position, mBytes, pointSize);
  appendTranscript(position, nBytes, pointSize);
  appendTranscript(position, proof.share, pointSize);
  appendTranscript(position, peerBytes, pointSize);
  appendTranscript(position, zBytes.data, pointSize);
  appendTranscript(position, vBytes.data, pointSize);
  appendTranscript(position, w0Bytes.data, hashSize);

  return sha256(transcript.data, position - transcript.data, mainKey.data)
      && hkdf(mainKey.data, "", "ConfirmationKeys", confirmationKeys.data, sizeof(confirmationKeys.data))
      && hkdf(mainKey.data, "", "SharedKey", proof.sharedKey.data, hashSize)
      && hmac(confirmationKeys.data, peerBytes, proof.confirmation.data)
      && hmac(confirmationKeys.data + hashSize, proof.share, proof.expectedDeviceConfirmation.data);
}

bool proveWithPassword(const char* credential, const uint8_t* salt, size_t saltLength,
                       unsigned iterations, const uint8_t* localRandom, const uint8_t* peerRandom,
                       const uint8_t* share, size_t shareLength, Proof& proof) {
  Secret<80> material;
  uint8_t contextInput[7 + 2 * hashSize];
  uint8_t context[hashSize];
  memcpy(contextInput, "PAKE V1", 7);
  memcpy(contextInput + 7, localRandom, hashSize);
  memcpy(contextInput + 7 + hashSize, peerRandom, hashSize);
  Group group;
  Integer w0, w1, ephemeral;
  return mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0
      && mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,
          reinterpret_cast<const uint8_t*>(credential), strlen(credential), salt, saltLength,
          iterations, sizeof(material.data), material.data) == 0
      && mbedtls_mpi_read_binary(&w0, material.data, 40) == 0
      && mbedtls_mpi_read_binary(&w1, material.data + 40, 40) == 0
      && mbedtls_mpi_mod_mpi(&w0, &w0, &group.N) == 0
      && mbedtls_mpi_mod_mpi(&w1, &w1, &group.N) == 0
      && mbedtls_ecp_gen_privkey(&group, &ephemeral, randomBytes, nullptr) == 0
      && sha256(contextInput, sizeof(contextInput), context)
      && prove(group, w0, w1, ephemeral, context, sizeof(context), "", "", share, shareLength, proof);
}

const cJSON* member(const cJSON* object, const char* name) {
  return cJSON_GetObjectItemCaseSensitive(object, name);
}

const char* text(const cJSON* object, const char* name) {
  const char* value = cJSON_GetStringValue(member(object, name));
  return value ? value : "";
}

bool wholeNumber(const cJSON* object, const char* name, int low, int high, int& result) {
  const cJSON* item = member(object, name);
  if (!cJSON_IsNumber(item) || !isfinite(item->valuedouble) || item->valuedouble < low
      || item->valuedouble > high || trunc(item->valuedouble) != item->valuedouble) return false;
  result = static_cast<int>(item->valuedouble);
  return true;
}

bool numberIs(const cJSON* object, const char* name, int value) {
  int result;
  return wholeNumber(object, name, value, value, result);
}

bool decode(const char* value, uint8_t* output, size_t capacity, size_t& size) {
  return mbedtls_base64_decode(output, capacity, &size,
      reinterpret_cast<const uint8_t*>(value), strlen(value)) == 0;
}

String encode(const uint8_t* bytes, size_t length) {
  unsigned char result[96] = {};
  size_t written = 0;
  if (mbedtls_base64_encode(result, sizeof(result), &written, bytes, length) != 0) return "";
  return String(reinterpret_cast<const char*>(result));
}

class BoundedResponse : public Stream {
 public:
  uint8_t data[responseLimit + 1] = {};
  size_t length = 0;

  size_t write(uint8_t value) override { return write(&value, 1); }
  size_t write(const uint8_t* source, size_t size) override {
    if (size > responseLimit - length) return 0;
    memcpy(data + length, source, size);
    length += size;
    return size;
  }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
};

int post(const String& url, const char* contentType, const uint8_t* bytes, size_t size, BoundedResponse& result) {
  NetworkClient client;
  HTTPClient http;
  http.setTimeout(3000);
  http.setConnectTimeout(2000);
  if (!http.begin(client, url)) return -1;
  http.addHeader("Content-Type", contentType);
  int status = http.POST(const_cast<uint8_t*>(bytes), size);
  if (status == 200 && (http.getSize() > static_cast<int>(responseLimit) || http.writeToStream(&result) < 0)) {
    status = -1;
  }
  http.end();
  return status;
}

Json postJson(const String& url, const String& body) {
  BoundedResponse reply;
  if (post(url, "application/json", reinterpret_cast<const uint8_t*>(body.c_str()), body.length(), reply) != 200) {
    return Json(nullptr, cJSON_Delete);
  }
  return Json(cJSON_ParseWithLengthOpts(reinterpret_cast<const char*>(reply.data), reply.length + 1,
      nullptr, true), cJSON_Delete);
}

bool initSession(const uint8_t* secret, psa_key_id_t& key, uint8_t* nonce) {
  Secret<16> bytes;
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
  psa_set_key_algorithm(&attributes, PSA_ALG_CCM);
  return hkdf(secret, "tp-kdf-salt-aes128-key", "tp-kdf-info-aes128-key", bytes.data, sizeof(bytes.data))
      && hkdf(secret, "tp-kdf-salt-aes128-iv", "tp-kdf-info-aes128-iv", nonce, 12)
      && psa_import_key(&attributes, bytes.data, sizeof(bytes.data), &key) == PSA_SUCCESS;
}

void setSequence(uint8_t* nonce, uint32_t sequence) {
  for (unsigned index = 0; index < 4; ++index) nonce[8 + index] = sequence >> (24 - 8 * index);
}

}  // namespace

TpapMeter::~TpapMeter() { close(); }

void TpapMeter::close() {
  if (key_) psa_destroy_key(key_);
  key_ = 0;
  sessionUrl_ = "";
  mbedtls_platform_zeroize(baseNonce_, sizeof(baseNonce_));
}

const char* TpapMeter::connect(const IPAddress& address, const char* credential) {
  close();
  String root = "http://" + address.toString();
  Json discover = postJson(root + "/", R"({"method":"login","params":{"sub_method":"discover"}})");
  if (!discover) return "P110 unreachable";
  const cJSON* mode = member(member(discover.get(), "result"), "tpap");
  const cJSON* modes = member(mode, "pake");
  const cJSON* passcodeMode = cJSON_GetArrayItem(modes, 0);
  if (!numberIs(discover.get(), "error_code", 0) || !numberIs(mode, "tls", 0)
      || !numberIs(mode, "port", 80) || !cJSON_IsArray(modes) || cJSON_GetArraySize(modes) != 1
      || !cJSON_IsNumber(passcodeMode) || passcodeMode->valuedouble != 2) return "P110 mode unsupported";
  discover.reset();

  uint8_t localRandom[hashSize];
  esp_fill_random(localRandom, sizeof(localRandom));
  String registration = R"({"method":"login","params":{"sub_method":"pake_register","username":"21232f297a57a5a743894a0e4a801fc3","user_random":")"
      + encode(localRandom, sizeof(localRandom)) + R"(","cipher_suites":[1],"encryption":["aes_128_ccm"],"passcode_type":"userpw"}})";
  Json registerReply = postJson(root + "/", registration);
  if (!registerReply) return "P110 did not respond";
  if (!numberIs(registerReply.get(), "error_code", 0)) return "P110 sign-in refused";

  const cJSON* reply = member(registerReply.get(), "result");
  const cJSON* transform = member(reply, "extra_crypt");
  int iterations;
  uint8_t peerRandom[hashSize], salt[64], share[pointSize];
  size_t peerLength = 0, saltLength = 0, shareLength = 0;
  if (strcmp(text(transform, "type"), "password_shadow") != 0
      || !numberIs(member(transform, "params"), "passwd_id", 2)
      || !numberIs(reply, "cipher_suites", 1) || strcmp(text(reply, "encryption"), "aes_128_ccm") != 0
      || !wholeNumber(reply, "iterations", 1, 100000, iterations)
      || !decode(text(reply, "dev_random"), peerRandom, sizeof(peerRandom), peerLength) || peerLength != hashSize
      || !decode(text(reply, "dev_salt"), salt, sizeof(salt), saltLength) || !saltLength
      || !decode(text(reply, "dev_share"), share, sizeof(share), shareLength) || shareLength != pointSize) {
    return "P110 mode unsupported";
  }
  registerReply.reset();

  Proof proof;
  if (!proveWithPassword(credential, salt, saltLength, iterations, localRandom, peerRandom,
      share, shareLength, proof)) return "TPAP proof failed";

  String confirmRequest = R"({"method":"login","params":{"sub_method":"pake_share","user_share":")"
      + encode(proof.share, sizeof(proof.share)) + R"(","user_confirm":")"
      + encode(proof.confirmation.data, hashSize) + R"("}})";
  Json confirm = postJson(root + "/", confirmRequest);
  if (!confirm) return "P110 did not respond";
  if (!numberIs(confirm.get(), "error_code", 0)) return "Tapo password refused";

  const cJSON* session = member(confirm.get(), "result");
  uint8_t actualConfirmation[hashSize];
  size_t confirmationLength = 0;
  const char* token = text(session, "stok");
  int startSequence;
  if (!decode(text(session, "dev_confirm"), actualConfirmation, sizeof(actualConfirmation),
          confirmationLength) || confirmationLength != hashSize
      || mbedtls_ct_memcmp(actualConfirmation, proof.expectedDeviceConfirmation.data, hashSize) != 0) {
    return "P110 proof invalid";
  }
  if (!wholeNumber(session, "start_seq", INT32_MIN, INT32_MAX, startSequence)
      || !*token || strlen(token) > 128 || strspn(token,
          "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_") != strlen(token)
      || !initSession(proof.sharedKey.data, key_, baseNonce_)) return "P110 session invalid";
  sequence_ = static_cast<uint32_t>(startSequence);
  sessionUrl_ = root + "/stok=" + token + "/ds";
  return nullptr;
}

const char* TpapMeter::readWatts(int& watts) {
  if (!connected()) return "P110 disconnected";
  constexpr char request[] = R"({"method":"get_current_power","params":{}})";
  constexpr size_t requestLength = sizeof(request) - 1;
  uint8_t output[4 + requestLength + tagSize];
  size_t encryptedLength = 0;
  setSequence(baseNonce_, sequence_++);
  memcpy(output, baseNonce_ + 8, 4);
  if (psa_aead_encrypt(key_, PSA_ALG_CCM, baseNonce_, sizeof(baseNonce_), nullptr, 0,
      reinterpret_cast<const uint8_t*>(request), requestLength, output + 4, sizeof(output) - 4,
      &encryptedLength) != PSA_SUCCESS) return "TPAP encryption failed";

  BoundedResponse response;
  if (post(sessionUrl_, "application/octet-stream", output, encryptedLength + 4, response) != 200) {
    return "P110 read timed out";
  }
  uint8_t plain[responseLimit + 1] = {};
  size_t length = 0;
  if (response.length < 4 + tagSize || memcmp(output, response.data, 4) != 0
      || psa_aead_decrypt(key_, PSA_ALG_CCM, baseNonce_, sizeof(baseNonce_), nullptr, 0,
          response.data + 4, response.length - 4, plain, responseLimit, &length) != PSA_SUCCESS) {
    return "P110 session expired";
  }
  Json result(cJSON_ParseWithLengthOpts(reinterpret_cast<const char*>(plain), length + 1, nullptr, true), cJSON_Delete);
  if (!numberIs(result.get(), "error_code", 0)
      || !wholeNumber(member(result.get(), "result"), "current_power", 0, 10000, watts)) {
    return "P110 power unavailable";
  }
  return nullptr;
}

bool TpapMeter::selfTest() {
  if (psa_crypto_init() != PSA_SUCCESS) return false;
  Group group;
  Integer w0, w1, ephemeral;
  const char context[] = "SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256 Test Vectors";
  uint8_t peer[pointSize], confirmation[hashSize], deviceConfirmation[hashSize], shared[hashSize];
  Proof proof;
  return mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) == 0
      && mbedtls_mpi_read_string(&w0, 16, "bb8e1bbcf3c48f62c08db243652ae55d3e5586053fca77102994f23ad95491b3") == 0
      && mbedtls_mpi_read_string(&w1, 16, "7e945f34d78785b8a3ef44d0df5a1a97d6b3b460409a345ca7830387a74b1dba") == 0
      && mbedtls_mpi_read_string(&ephemeral, 16, "d1232c8e8693d02368976c174e2088851b8365d0d79a9eee709c6a05a2fad539") == 0
      && unhex("04c0f65da0d11927bdf5d560c69e1d7d939a05b0e88291887d679fcadea75810fb"
           "5cc1ca7494db39e82ff2f50665255d76173e09986ab46742c798a9a68437b048", peer, sizeof(peer))
      && unhex("926cc713504b9b4d76c9162ded04b5493e89109f6d89462cd33adc46fda27527", confirmation, sizeof(confirmation))
      && unhex("9747bcc4f8fe9f63defee53ac9b07876d907d55047e6ff2def2e7529089d3e68", deviceConfirmation, sizeof(deviceConfirmation))
      && unhex("0c5f8ccd1413423a54f6c1fb26ff01534a87f893779c6e68666d772bfd91f3e7", shared, sizeof(shared))
      && prove(group, w0, w1, ephemeral, reinterpret_cast<const uint8_t*>(context), sizeof(context) - 1,
          "client", "server", peer, sizeof(peer), proof)
      && mbedtls_ct_memcmp(confirmation, proof.confirmation.data, hashSize) == 0
      && mbedtls_ct_memcmp(deviceConfirmation, proof.expectedDeviceConfirmation.data, hashSize) == 0
      && mbedtls_ct_memcmp(shared, proof.sharedKey.data, hashSize) == 0;
}
