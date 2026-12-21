#pragma once

#include <Arduino.h>
#include <psa/crypto.h>

class TpapMeter {
 public:
  ~TpapMeter();
  // Password credential is the 40-character lowercase digest expected by this P110 firmware.
  const char* connect(const IPAddress& address, const char* credential);
  const char* readWatts(int& watts);
  void close();
  bool connected() const { return key_ != 0; }
  static bool selfTest();

 private:
  String sessionUrl_;
  psa_key_id_t key_ = 0;
  uint8_t baseNonce_[12] = {};
  uint32_t sequence_ = 0;
};
