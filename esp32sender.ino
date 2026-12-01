
#include <WiFi.h>
#include <Keypad.h>
#include <ArduinoJson.h>
#include <Preferences.h>
#include <mbedtls/gcm.h>
#include <mbedtls/base64.h>
#include <esp_system.h>

// ================= WIFI SETTINGS =================

const char* ssid = "esp32";
const char* password = "123456789";

// ================= RELAY SETTINGS =================

const char* relayIP = "10.79.136.162";
const uint16_t relayPort = 6001;

// ================= AES-256 KEY =================

uint8_t aesKey[32] = {
  0x2f, 0x89, 0xd1, 0x91, 0x04, 0x9e, 0x6f, 0x42,
  0xfc, 0x45, 0xcf, 0xe1, 0xbf, 0x09, 0x69, 0x37,
  0x54, 0x9e, 0x45, 0xc7, 0xd6, 0x63, 0x0f, 0x15,
  0xb9, 0x89, 0x6f, 0x78, 0x05, 0xbc, 0xda, 0x25
};

// ================= SEQUENCE STORAGE =================

Preferences senderPrefs;

uint64_t sequenceNumber = 5;

// Receiver currently remembers sequence 5.
// If Sender has no saved counter, start from 5.
const uint64_t INITIAL_SEQUENCE = 5;

// ================= KEYPAD SETTINGS =================

const byte ROWS = 4;
const byte COLS = 4;

char keys[ROWS][COLS] = {
  {'1', '2', '3', 'A'},
  {'4', '5', '6', 'B'},
  {'7', '8', '9', 'C'},
  {'*', '0', '#', 'D'}
};

byte rowPins[ROWS] = {13, 12, 14, 27};
byte colPins[COLS] = {26, 25, 33, 32};

Keypad keypad = Keypad(makeKeymap(keys), rowPins, colPins, ROWS, COLS);

String message = "";

// ================= WIFI CONNECTION =================

void connectWiFi() {
  Serial.println();
  Serial.println("[WIFI] Connecting...");

  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);

  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }

  Serial.println();
  Serial.println("[WIFI] Connected!");
  Serial.print("[WIFI] Sender IP: ");
  Serial.println(WiFi.localIP());
}

// ================= BASE64 ENCODING =================

bool encodeBase64(
  const uint8_t* input,
  size_t inputLength,
  char* output,
  size_t outputSize
) {
  size_t outputLength = 0;

  int result = mbedtls_base64_encode(
    (unsigned char*)output,
    outputSize,
    &outputLength,
    input,
    inputLength
  );

  if (result != 0) {
    Serial.println("[ERROR] Base64 Encoding Failed!");
    return false;
  }

  output[outputLength] = '\0';
  return true;
}

// ================= AES-256-GCM ENCRYPTION =================

bool encryptMessage(
  String plaintext,
  uint64_t sequence,
  uint8_t* nonce,
  uint8_t* encryptedData,
  size_t& encryptedLength
) {
  // Generate random 12-byte nonce
  esp_fill_random(nonce, 12);

  // Sequence number as 8-byte big-endian AAD
  uint8_t aad[8];

  for (int i = 0; i < 8; i++) {
    aad[7 - i] = (uint8_t)(sequence >> (i * 8));
  }

  uint8_t plaintextBytes[101];

  size_t plaintextLength = plaintext.length();

  if (plaintextLength == 0 || plaintextLength > 100) {
    Serial.println("[ERROR] Invalid Message Length!");
    return false;
  }

  memcpy(plaintextBytes, plaintext.c_str(), plaintextLength);

  uint8_t ciphertext[100];
  uint8_t tag[16];

  mbedtls_gcm_context ctx;
  mbedtls_gcm_init(&ctx);

  int result = mbedtls_gcm_setkey(
    &ctx,
    MBEDTLS_CIPHER_ID_AES,
    aesKey,
    256
  );

  if (result != 0) {
    Serial.println("[ERROR] AES Key Setup Failed!");
    mbedtls_gcm_free(&ctx);
    return false;
  }

  result = mbedtls_gcm_crypt_and_tag(
    &ctx,
    MBEDTLS_GCM_ENCRYPT,
    plaintextLength,
    nonce,
    12,
    aad,
    8,
    plaintextBytes,
    ciphertext,
    16,
    tag
  );

  mbedtls_gcm_free(&ctx);

  if (result != 0) {
    Serial.println("[ERROR] AES Encryption Failed!");
    return false;
  }

  // Combine ciphertext + 16-byte authentication tag
  memcpy(encryptedData, ciphertext, plaintextLength);
  memcpy(encryptedData + plaintextLength, tag, 16);

  encryptedLength = plaintextLength + 16;

  Serial.println("[AES] Encryption Successful!");
  return true;
}

// ================= SEND MESSAGE =================

void sendMessage(String plaintext) {

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[WIFI] Reconnecting...");
    connectWiFi();
  }

  if (sequenceNumber == UINT64_MAX) {
    Serial.println("[ERROR] Sequence Number Exhausted!");
    return;
  }

  uint64_t nextSequence = sequenceNumber + 1;

  Serial.println();
  Serial.println("========== SENDING MESSAGE ==========");

  Serial.print("[MESSAGE] ");
  Serial.println(plaintext);

  Serial.print("[SEQUENCE] ");
  Serial.println((unsigned long long)nextSequence);

  // Encrypt message
  uint8_t nonce[12];
  uint8_t encryptedData[116];
  size_t encryptedLength = 0;

  if (!encryptMessage(
        plaintext,
        nextSequence,
        nonce,
        encryptedData,
        encryptedLength
      )) {
    return;
  }

  // Encode nonce and ciphertext + tag
  char nonceB64[32];
  char ciphertextB64[200];

  if (!encodeBase64(nonce, 12, nonceB64, sizeof(nonceB64))) {
    return;
  }

  if (!encodeBase64(
        encryptedData,
        encryptedLength,
        ciphertextB64,
        sizeof(ciphertextB64)
      )) {
    return;
  }

  // Create JSON packet
  DynamicJsonDocument doc(512);

  doc["sequence"] = nextSequence;
  doc["nonce"] = nonceB64;
  doc["ciphertext"] = ciphertextB64;

  String jsonPacket;
  serializeJson(doc, jsonPacket);

  Serial.println("[PACKET] JSON Created!");

  // Save sequence BEFORE transmission.
  // This prevents sequence reuse after power loss.
  size_t savedBytes = senderPrefs.putULong64(
    "lastSeq",
    nextSequence
  );

  if (savedBytes == 0) {
    Serial.println("[ERROR] Sequence Storage Failed!");
    Serial.println("[NETWORK] Packet Not Sent!");
    return;
  }

  sequenceNumber = nextSequence;

  Serial.println("[SEQUENCE] Saved Permanently!");

  // Connect to Python Relay
  WiFiClient client;
  client.setTimeout(5000);

  Serial.println("[NETWORK] Connecting to Relay...");

  if (!client.connect(relayIP, relayPort)) {
    Serial.println("[ERROR] Relay Connection Failed!");
    client.stop();
    return;
  }

  Serial.println("[NETWORK] Relay Connected!");

  // 4-byte big-endian packet length
  uint32_t packetLength = jsonPacket.length();

  uint8_t header[4] = {
    (uint8_t)(packetLength >> 24),
    (uint8_t)(packetLength >> 16),
    (uint8_t)(packetLength >> 8),
    (uint8_t)packetLength
  };

  size_t headerSent = client.write(header, 4);

  size_t packetSent = client.write(
    (const uint8_t*)jsonPacket.c_str(),
    jsonPacket.length()
  );

  client.flush();

  if (headerSent != 4 || packetSent != jsonPacket.length()) {
    Serial.println("[ERROR] Packet Transmission Incomplete!");
    client.stop();
    return;
  }

  Serial.println("[NETWORK] Packet Sent!");

  client.stop();

  Serial.println("=====================================");
}

// ================= SETUP =================

void setup() {

  Serial.begin(115200);
  delay(1000);

  Serial.println();
  Serial.println("=================================");
  Serial.println("       SECURELINK SENDER");
  Serial.println("=================================");

  // Load persistent sequence number
  senderPrefs.begin("securelink_tx", false);

  uint64_t savedSequence = senderPrefs.getULong64(
    "lastSeq",
    INITIAL_SEQUENCE
  );

  // Never start below the Receiver's known sequence
  if (savedSequence < INITIAL_SEQUENCE) {
    savedSequence = INITIAL_SEQUENCE;
    senderPrefs.putULong64("lastSeq", savedSequence);
  }

  sequenceNumber = savedSequence;

  Serial.print("[SEQUENCE] Last Saved Sequence: ");
  Serial.println((unsigned long long)sequenceNumber);

  connectWiFi();

  Serial.println();
  Serial.println("[KEYPAD] Ready!");
  Serial.println("Enter message using keypad.");
  Serial.println("* = Delete last character");
  Serial.println("# = Send message");
}

// ================= MAIN LOOP =================

void loop() {

  char key = keypad.getKey();

  if (key) {

    if (key == '*') {

      if (message.length() > 0) {
        message.remove(message.length() - 1);
      }

      Serial.print("\r[MESSAGE] ");
      Serial.print(message);
      Serial.print("   ");

    }

    else if (key == '#') {

      if (message.length() > 0) {

        Serial.println();
        sendMessage(message);

        message = "";

        Serial.println();
        Serial.println("[KEYPAD] Ready for next message.");

      } else {
        Serial.println("[WARNING] Message is Empty!");
      }

    }

    else {

      if (message.length() < 100) {

        message += key;

        Serial.print("[MESSAGE] ");
        Serial.println(message);

      } else {
        Serial.println("[WARNING] Maximum 100 Characters!");
      }

    }
  }
}
