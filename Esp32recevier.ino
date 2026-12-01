
#include <WiFi.h>
#include <ArduinoJson.h>
#include <mbedtls/gcm.h>
#include <mbedtls/base64.h>
#include <Preferences.h>

// WIFI SETTINGS

const char* ssid = "esp32";
const char* password = "123456789";

// TCP SERVER

WiFiServer server(6002);

const int MAX_PACKET_SIZE = 2048;
const int NONCE_SIZE = 12;
const int TAG_SIZE = 16;

// =====================================
// AES-256 SHARED KEY
// =====================================

const uint8_t sharedKey[32] = {
  0x2f, 0x89, 0xd1, 0x91,
  0x04, 0x9e, 0x6f, 0x42,
  0xfc, 0x45, 0xcf, 0xe1,
  0xbf, 0x09, 0x69, 0x37,
  0x54, 0x9e, 0x45, 0xc7,
  0xd6, 0x63, 0x0f, 0x15,
  0xb9, 0x89, 0x6f, 0x78,
  0x05, 0xbc, 0xda, 0x25
};

// =====================================
// PERSISTENT REPLAY PROTECTION
// =====================================

Preferences replayPrefs;

uint64_t lastSequence = 0;

// =====================================
// READ EXACT BYTES
// =====================================

bool readExact(
  WiFiClient& client,
  uint8_t* buffer,
  size_t length,
  unsigned long timeoutMs = 5000
) {

  size_t received = 0;
  unsigned long start = millis();

  while (
    received < length &&
    client.connected() &&
    millis() - start < timeoutMs
  ) {

    if (client.available()) {

      int count = client.read(
        buffer + received,
        length - received
      );

      if (count > 0) {
        received += count;
        start = millis();
      }

    } else {
      delay(1);
    }
  }

  return received == length;
}

// =====================================
// BASE64 DECODING
// =====================================

bool decodeBase64(
  String encoded,
  uint8_t* output,
  size_t outputSize,
  size_t& decodedLength
) {

  int result = mbedtls_base64_decode(
    output,
    outputSize,
    &decodedLength,
    (const unsigned char*)encoded.c_str(),
    encoded.length()
  );

  return result == 0;
}

// =====================================
// AES-256-GCM DECRYPTION
// =====================================

bool decryptMessage(
  uint8_t* nonce,
  uint8_t* encryptedData,
  size_t encryptedLength,
  uint64_t sequence,
  uint8_t* plaintext,
  size_t& plaintextLength
) {

  if (encryptedLength < TAG_SIZE) {
    Serial.println("[ERROR] Invalid encrypted data!");
    return false;
  }

  size_t cipherLength = encryptedLength - TAG_SIZE;

  uint8_t aad[8];

  for (int i = 0; i < 8; i++) {
    aad[i] = (sequence >> (56 - 8 * i)) & 0xFF;
  }

  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);

  int result = mbedtls_gcm_setkey(
    &ctx,
    MBEDTLS_CIPHER_ID_AES,
    sharedKey,
    256
  );

  if (result != 0) {
    mbedtls_gcm_free(&ctx);
    Serial.println("[ERROR] AES Key Setup Failed!");
    return false;
  }

  uint8_t* tag = encryptedData + cipherLength;

  result = mbedtls_gcm_auth_decrypt(
    &ctx,
    cipherLength,
    nonce,
    NONCE_SIZE,
    aad,
    sizeof(aad),
    tag,
    TAG_SIZE,
    encryptedData,
    plaintext
  );

  mbedtls_gcm_free(&ctx);

  if (result != 0) {
    Serial.println("[SECURITY] Authentication Failed!");
    Serial.println("[SECURITY] Message Tampered or Invalid!");
    return false;
  }

  plaintextLength = cipherLength;
  plaintext[plaintextLength] = '\0';

  return true;
}

// =====================================
// PROCESS PACKET
// =====================================

void processPacket(
  uint8_t* packet,
  size_t packetLength
) {

  JsonDocument doc;

  DeserializationError error =
    deserializeJson(doc, packet, packetLength);

  if (error) {
    Serial.println("[ERROR] JSON Parsing Failed!");
    return;
  }

  if (
    !doc["sequence"].is<uint64_t>() ||
    !doc["nonce"].is<const char*>() ||
    !doc["ciphertext"].is<const char*>()
  ) {

    Serial.println("[ERROR] Invalid JSON Fields!");
    return;
  }

  uint64_t sequence =
    doc["sequence"].as<uint64_t>();

  String encodedNonce =
    doc["nonce"].as<String>();

  String encodedCiphertext =
    doc["ciphertext"].as<String>();

  Serial.println("\n===== PACKET RECEIVED =====");

  Serial.print("Sequence: ");
  Serial.println((unsigned long long)sequence);

  // Check replay
  if (sequence <= lastSequence) {

    Serial.println("[SECURITY] REPLAY ATTACK DETECTED!");
    Serial.println("[SECURITY] Packet Rejected!");

    return;
  }

  // Decode nonce
  uint8_t nonce[NONCE_SIZE];
  size_t nonceLength = 0;

  if (
    !decodeBase64(
      encodedNonce,
      nonce,
      sizeof(nonce),
      nonceLength
    ) ||
    nonceLength != NONCE_SIZE
  ) {

    Serial.println("[ERROR] Invalid Nonce!");
    return;
  }

  // Decode ciphertext and tag
  uint8_t encryptedData[MAX_PACKET_SIZE];
  size_t encryptedLength = 0;

  if (
    !decodeBase64(
      encodedCiphertext,
      encryptedData,
      sizeof(encryptedData),
      encryptedLength
    )
  ) {

    Serial.println("[ERROR] Base64 Decoding Failed!");
    return;
  }

  if (
    encryptedLength < TAG_SIZE ||
    encryptedLength > MAX_PACKET_SIZE
  ) {

    Serial.println("[ERROR] Invalid Ciphertext Length!");
    return;
  }

  // Decrypt and authenticate
  uint8_t plaintext[MAX_PACKET_SIZE + 1];
  size_t plaintextLength = 0;

  bool success = decryptMessage(
    nonce,
    encryptedData,
    encryptedLength,
    sequence,
    plaintext,
    plaintextLength
  );

  if (!success) {

    Serial.println("[RECEIVER] Packet Rejected!");
    return;
  }

  // Update sequence after successful authentication
  lastSequence = sequence;

  // Save sequence permanently in ESP32 NVS
  size_t savedBytes = replayPrefs.putULong64(
    "lastSeq",
    lastSequence
  );

  if (savedBytes == 0) {

    Serial.println("[ERROR] Sequence Storage Failed!");
    Serial.println("[RECEIVER] Packet Not Accepted!");
    return;
  }

  Serial.println("\n===== SECURITY RESULT =====");

  Serial.println("[SUCCESS] Authentication Verified!");
  Serial.println("[SUCCESS] Message Decrypted!");

  Serial.print("Original Message: ");
  Serial.write(plaintext, plaintextLength);
  Serial.println();

  Serial.println("[STORAGE] Sequence Saved!");
  Serial.println("[SECURITY] Packet Accepted!");

  Serial.println("===========================\n");
}

// =====================================
// WIFI CONNECTION
// =====================================

void connectWiFi() {

  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);

  Serial.print("Connecting to WiFi");

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println("\nWiFi Connected!");

  Serial.print("Receiver IP: ");
  Serial.println(WiFi.localIP());
}

// =====================================
// SETUP
// =====================================

void setup() {

  Serial.begin(115200);
  delay(1000);

  Serial.println("\n================================");
  Serial.println("    SECURELINK RECEIVER ESP32");
  Serial.println("================================");

  // Initialize persistent storage
  replayPrefs.begin("securelink", false);

  lastSequence = replayPrefs.getULong64(
    "lastSeq",
    0
  );

  Serial.print("Last Saved Sequence: ");
  Serial.println((unsigned long long)lastSequence);

  connectWiFi();

  server.begin();

  Serial.println("TCP Server Started!");
  Serial.println("Port: 6002");
  Serial.println("AES-256-GCM Ready!");
  Serial.println("Persistent Replay Protection Ready!");
  Serial.println("Waiting for Python Relay...");
}

// =====================================
// MAIN LOOP
// =====================================

void loop() {

  WiFiClient client = server.available();

  if (client) {

    Serial.println("\n[RECEIVER] Relay Connected!");

    uint8_t header[4];

    while (client.connected()) {

      if (!readExact(client, header, 4)) {
        break;
      }

      uint32_t packetLength =
        ((uint32_t)header[0] << 24) |
        ((uint32_t)header[1] << 16) |
        ((uint32_t)header[2] << 8) |
        ((uint32_t)header[3]);

      if (
        packetLength == 0 ||
        packetLength > MAX_PACKET_SIZE
      ) {

        Serial.println("[ERROR] Invalid Packet Size!");
        break;
      }

      uint8_t packet[MAX_PACKET_SIZE + 1];

      if (!readExact(client, packet, packetLength)) {

        Serial.println("[ERROR] Incomplete Packet!");
        break;
      }

      packet[packetLength] = '\0';

      processPacket(packet, packetLength);
    }

    client.stop();

    Serial.println("[RECEIVER] Relay Disconnected!");
  }
}
