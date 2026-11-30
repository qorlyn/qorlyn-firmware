/* ============================================================================
 * Qorlyn Firmware - V.0.1.0 (Alpha)
 *
 * Copyright (C) 2026 Emanuele Ferraro (github.com/emanueleferraro)
 * Copyright (C) 2026 Qorlyn (github.com/qorlyn)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * ----------------------------------------------------------------------------
 * ML-KEM (Kyber-512) + AES-256-GCM + Onion routing (X25519 effimero per-hop)
 * + Multi-protocol transport (LoRa / WiFi STA+AP / BLE peripheral+central)
 * ----------------------------------------------------------------------------
 * Connect with us:
 *   🌐 Website:  https://qorlyn.org
 *   📧 Email:    qorlyn@qorlyn.org
 *   💬 Forum:    https://forum.qorlyn.org
 *    @ Discord:  qorlyn.org/discord
 *    @ Telegram: qorlyn.org/telegram
 *    @ GitHub:   qorlyn.org/github
 *    Donate:     qorlyn.org/donate
 NOTE: CODE NOT TESTED.
 * ==========================================================================*/

#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <Arduino.h>
#include "mbedtls/hmac_drbg.h"
#include <nvs.h>
#include <bootloader_random.h>
#include <esp_wifi.h>
#include <sys/time.h>
#include <esp_system.h>
#include <driver/rtc_io.h>
#include <driver/gpio.h>
#include <atomic>
#include <esp_mac.h>
#include <esp_sleep.h>
#include <esp_attr.h>
#include "mbedtls/gcm.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/md.h"
#include "mbedtls/sha256.h"
#include "mbedtls/platform_util.h"
extern "C" {
#include "mbedtls/constant_time.h"
}
#include <Preferences.h>
#include <RadioLib.h>
#include <SPI.h>
#include <WiFi.h>
#include <WiFiUdp.h>
#include <ESPAsyncWebServer.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEClient.h>
#include <BLEUtils.h>
#include <BLE2902.h>
#include "pqc_kyber.h"
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>

// ============================================================================
// 1. HARDWARE
// ============================================================================
#define OLED_SDA 17
#define OLED_SCL 18
#define OLED_RST 21
#define OLED_PWR 36
//#define OLED_PWR 32
#define SCREEN_WIDTH 128
#define SCREEN_HEIGHT 64

#define LORA_CS     8
#define LORA_DIO1   14
#define LORA_RST    12
#define LORA_BUSY   13
#define LORA_SCK    9
#define LORA_MISO   11
#define LORA_MOSI   10

#define BUTTON_PIN      GPIO_NUM_0
#define RADIO_DIO1_PIN  GPIO_NUM_14

SPIClass spi(FSPI);
SPISettings spiSettings(100000, MSBFIRST, SPI_MODE0);
SX1262 radio = new Module(LORA_CS, LORA_DIO1, LORA_RST, LORA_BUSY, spi, spiSettings);

// ============================================================================
// 2. PROTOCOLLO
// ============================================================================
#define G_VERSION            0x04
#define STX_BYTE             0x02
#define ETX_BYTE             0x03

#define DEFAULT_TTL          3
#define MAX_FRAMES           8
#define FRAME_PAYLOAD        128
#define MAX_MESSAGE_BYTES    (MAX_FRAMES * FRAME_PAYLOAD)
#define BROADCAST_ID         0xFFFFFFFFu

#define CACHE_SIZE           32
#define MAX_PEERS            12
#define MAX_OUTGOING         6
#define ACK_TIMEOUT_MS       3000
#define ACK_MAX_RETRIES      3
#define RX_SLOT_COUNT        4
#define RX_RECEIPT_COUNT     24
#define RX_RECEIPT_TIMEOUT   (ACK_TIMEOUT_MS * (ACK_MAX_RETRIES + 2UL))
#define RX_SESSION_TIMEOUT   120000UL
#define RELAY_DEDUP_MS       (ACK_TIMEOUT_MS / 2)
#define HEARTBEAT_INTERVAL_MS 30000UL
#define LASTSEEN_RESET_MS    60000UL

#define KYBER_PK_SIZE        800
#define KYBER_SK_SIZE        1632
#define KYBER_CT_SIZE        768
static constexpr uint8_t AUTH_VERSION = 1;
static constexpr size_t AUTH_NONCE_SIZE = 16;
static constexpr size_t AUTH_HASH_SIZE = 32;
static constexpr size_t AUTH_SCALAR_SIZE = 32;
static constexpr size_t AUTH_PUB_SIZE = 65;
static constexpr size_t AUTH_SIG_SIZE = 64;
static constexpr size_t AUTH_PIN_LIMIT = 16;

// X25519
#define X25519_KEY_SIZE      32

// Onion
#define ONION_MAX_HOPS       6
#define ONION_LAYER_HDR      8
#define ONION_EPH_PUB        32
#define ONION_LAYER_OVERHEAD (ONION_EPH_PUB + 12 + 16 + ONION_LAYER_HDR)
#define ONION_TOKEN_LEN      4
#define ONION_INNER_HDR      8
#define ONION_MAX_PAYLOAD    (MAX_MESSAGE_BYTES - ONION_LAYER_OVERHEAD * ONION_MAX_HOPS - ONION_INNER_HDR)
#define ONION_TRACKER_SIZE   4
#define ONION_TRACKER_TTL    (RX_RECEIPT_TIMEOUT * (ONION_MAX_HOPS + 2UL))

// WiFi
#define WIFI_SSID_PREFIX     "QORLYN-"
#define UDP_DATA_PORT        4200
static constexpr uint8_t WIFI_MESH_CHANNEL = 1;
static constexpr uint32_t WIFI_STA_START_DELAY_MS = 3000;
static constexpr uint32_t WIFI_STA_PASSIVE_DWELL_MS = 220;
static constexpr uint32_t WIFI_STA_SCAN_TIMEOUT_MS = 2000;
static constexpr uint32_t WIFI_STA_CONNECT_TIMEOUT_MS = 8000;
static constexpr uint32_t WIFI_STA_RETRY_MS = 60000;
static constexpr uint32_t WIFI_STA_LINK_LOSS_MS = 15000;
static constexpr uint32_t WIFI_STA_AP_CLIENT_DEFER_MS = 10000;
static constexpr uint16_t WIFI_STA_SCAN_RECORD_LIMIT = 64;
static constexpr uint32_t ACCESS_RECORD_VERSION = 1;
static constexpr size_t ACCESS_PASSWORD_BYTES = 16;
static constexpr size_t ACCESS_PASSWORD_HEX = 2 * ACCESS_PASSWORD_BYTES;
static constexpr size_t WEB_CSRF_BYTES = 32;
static constexpr size_t STA_CREDENTIAL_LIMIT = 8;
static constexpr size_t WPA_PASSPHRASE_LIMIT = 63;

// BLE
#define BLE_DEVICE_PREFIX    "QORLYN"
#define BLE_SVC_UUID         "6e400001-b5a3-f393-e0a9-e50e24dcca9e"
#define BLE_RX_CHAR_UUID     "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
#define BLE_TX_CHAR_UUID     "6e400003-b5a3-f393-e0a9-e50e24dcca9e"
#define BLE_MTU_PAYLOAD      480
#define BLE_SCAN_INTERVAL_MS 15000
#define BLE_MAX_CENTRALS     2

// Peer
#define PENDING_MAX          4
#define PENDING_TIMEOUT      300000UL
#define HYBRID_AUTO_LIMIT    3
#define BLOCKLIST_MAX        8
#define WHITELIST_MAX        8
#define REQUEST_MIN_INTERVAL 2000UL

// RTC magic per distinguere cold boot da warm reset
#define RTC_MAGIC            0x514F5302u  // Version of the authenticated RTC session layout.

static constexpr uint64_t PEER_SESSION_TIMEOUT_MS = 30ULL * 60 * 1000;
static constexpr uint32_t SLEEP_IDLE_MS = 10UL * 60UL * 1000UL;
static constexpr uint64_t SLEEP_TIMER_US = 60ULL * 1000000ULL;
static constexpr uint32_t RADIO_PARK_TIMEOUT_MS = 2000;

// ============================================================================
// 3. TIPI
// ============================================================================
enum GMessageType : uint8_t {
    MSG_HEARTBEAT        = 0x01,
    MSG_SOS_MEDIC        = 0x03,
    MSG_ACK              = 0x08,
    MSG_NACK             = 0x1B,
    MSG_CHAT             = 0x1C,
    MSG_ONION            = 0x22,
    MSG_ONION_ACK        = 0x23,
    MSG_AUTH_HELLO       = 0x26,
    MSG_AUTH_OFFER       = 0x27,
    MSG_AUTH_FINISH      = 0x28,
    MSG_AUTH_DONE        = 0x29
};

enum class SendMode : uint8_t { Encrypted, EmergencyPlaintext, Broadcast };
enum class SendResult : uint8_t { Accepted, InvalidTarget, Blocked, NoSession, TooLong, EncryptionFailed, QueueFull, Unavailable };
enum class DeliveryKind : uint8_t { Direct, Broadcast, OnionHop, OnionEndToEnd };
enum class DeliveryState : uint8_t { Pending, SentToTransport, Acknowledged, TransportFailed, TimedOut };
enum class ReceiveResult : uint8_t { Accepted, RetryLater, Rejected };

struct DeliveryEvent {
    DeliveryKind kind;
    DeliveryState state;
    uint32_t target;
    uint32_t id;
};

static void reportDelivery(DeliveryKind kind, DeliveryState state, uint32_t target, uint32_t id);

enum PacketFlags : uint8_t {
    FLAG_ENCRYPTED      = 0x01,
    FLAG_ACK_REQ        = 0x02,
    FLAG_RELAY_OK       = 0x04,
    FLAG_BROADCAST      = 0x08,
    FLAG_PLAINTEXT_WARN = 0x10,
    FLAG_NO_RETRY       = 0x20,
    FLAG_X25519_ENC     = 0x40
};

enum OnionFlags : uint8_t {
    ONION_FLAG_ACK_REQ  = 0x01
};

enum ProtoType : uint8_t {
    PROTO_LORA = 0,
    PROTO_WIFI = 1,
    PROTO_BT   = 2
};

enum PeerState : uint8_t {
    PEER_NONE        = 0,
    PEER_PENDING_IN  = 1,
    PEER_PENDING_OUT = 2,
    PEER_ESTABLISHED = 3
};

enum AcceptPolicy : uint8_t {
    POLICY_AUTO      = 0,
    POLICY_MANUAL    = 1,
    POLICY_WHITELIST = 2,
    POLICY_HYBRID    = 3
};

// ============================================================================
// 4. STRUTTURE
// ============================================================================
struct __attribute__((packed)) GPacket {
    uint8_t  stx;
    uint8_t  version;
    uint8_t  flags;
    uint32_t senderID;
    uint32_t targetID;
    uint16_t sessionID;
    uint8_t  msgType;
    uint8_t  ttl;
    uint8_t  frameIdx;
    uint8_t  totalFrames;
    uint16_t payloadLen;
    uint32_t timestamp;
    uint32_t seq;
    uint8_t  originProto;
    uint8_t  payload[FRAME_PAYLOAD];
    uint8_t  etx;
};

struct PeerSession {
    PeerState state;
    uint32_t  peerID;
    uint8_t   shared_secret[32];
    uint8_t   x25519_pk[X25519_KEY_SIZE];
    bool      has_x25519_pk;
    uint32_t  last_rx_seq;
    uint32_t  tx_seq;
    uint64_t last_activity;
    uint64_t last_request_time;
    uint8_t   lastSeenProto;
};

struct IncomingMessage {
    bool     active;
    uint32_t senderID;
    uint32_t targetID;
    uint16_t sessionID;
    uint8_t  msgType;
    uint8_t  flags;
    uint8_t  totalFrames;
    uint8_t  frameMask;
    uint8_t  completionFrame;
    uint16_t frameLens[MAX_FRAMES];
    uint16_t totalPayloadLen;
    uint32_t encryptedSeq;
    uint32_t encryptedTimestamp;
    uint8_t  data[MAX_MESSAGE_BYTES];
    unsigned long lastUpdate;
};

struct OutgoingMessage {
    bool     active;
    bool     started;
    uint32_t order;
    uint8_t  totalFrames;
    uint8_t  ackedMask;
    uint8_t  submittedMask;
    uint8_t  retries;
    GPacket  frames[MAX_FRAMES];
    unsigned long lastSend;
};

struct RelayReceipt {
    bool     valid;
    uint32_t senderID;
    uint32_t targetID;
    uint16_t sessionID;
    uint8_t  frameIdx;
    uint8_t  msgType;
    unsigned long forwardedAt;
};

struct StaCredential {
    uint32_t peerID;
    char password[WPA_PASSPHRASE_LIMIT + 1];
};

struct AccessCredentials {
    uint32_t version;
    char apPassword[ACCESS_PASSWORD_HEX + 1];
    char webPassword[ACCESS_PASSWORD_HEX + 1];
    StaCredential sta[STA_CREDENTIAL_LIMIT];
};

struct TxRequest { GPacket packet; };

struct OnionTracker {
    bool     active;
    uint32_t token;
    uint32_t targetID;
    unsigned long sentAt;
};

enum class AuthStage : uint8_t { HelloSent, ApproveHello, ApproveOffer, OfferSent, FinishSent };
enum class AuthPinState : uint8_t { Unknown, Match, Changed };

struct AuthHello {
    uint8_t version;
    uint8_t nonce[AUTH_NONCE_SIZE];
    uint8_t identity[AUTH_PUB_SIZE];
    uint8_t routeKey[X25519_KEY_SIZE];
    uint8_t kemKey[KYBER_PK_SIZE];
    uint8_t signature[AUTH_SIG_SIZE];
};

struct AuthOffer {
    uint8_t version;
    uint8_t initiatorNonce[AUTH_NONCE_SIZE];
    uint8_t responderNonce[AUTH_NONCE_SIZE];
    uint8_t helloHash[AUTH_HASH_SIZE];
    uint8_t identity[AUTH_PUB_SIZE];
    uint8_t routeKey[X25519_KEY_SIZE];
    uint8_t ciphertext[KYBER_CT_SIZE];
    uint8_t signature[AUTH_SIG_SIZE];
};

struct AuthConfirmation {
    uint8_t version;
    uint8_t initiatorNonce[AUTH_NONCE_SIZE];
    uint8_t responderNonce[AUTH_NONCE_SIZE];
    uint8_t previousHash[AUTH_HASH_SIZE];
    uint8_t proof[AUTH_HASH_SIZE];
    uint8_t signature[AUTH_SIG_SIZE];
};

static_assert(sizeof(AuthHello) == 978 && sizeof(AuthOffer) == 994 && sizeof(AuthConfirmation) == 161,
              "Authentication wire layout changed");
static_assert(sizeof(AuthHello) <= MAX_MESSAGE_BYTES && sizeof(AuthOffer) <= MAX_MESSAGE_BYTES &&
              sizeof(AuthConfirmation) <= MAX_MESSAGE_BYTES, "Authentication frame budget exceeded");

struct PendingPeer {
    bool active;
    AuthStage stage;
    uint32_t peerID;
    unsigned long since;
    uint8_t initiatorNonce[AUTH_NONCE_SIZE];
    uint8_t responderNonce[AUTH_NONCE_SIZE];
    uint8_t helloHash[AUTH_HASH_SIZE];
    uint8_t offerHash[AUTH_HASH_SIZE];
    uint8_t finishHash[AUTH_HASH_SIZE];
    uint8_t identity[AUTH_PUB_SIZE];
    uint8_t routeKey[X25519_KEY_SIZE];
    uint8_t material[KYBER_PK_SIZE];  // Received Kyber public key or ciphertext, according to the stage.
    uint8_t shared[AUTH_HASH_SIZE];  // New KEM secret until mutual key confirmation succeeds.
};

struct AuthPin {
    uint32_t peerID;
    uint8_t identity[AUTH_PUB_SIZE];
};

struct AuthStore {
    uint8_t privateKey[AUTH_SCALAR_SIZE];
    AuthPin pins[AUTH_PIN_LIMIT];
};

// ============================================================================
// 5. GLOBALI
// ============================================================================
RTC_NOINIT_ATTR uint32_t g_sessionCounter;
RTC_NOINIT_ATTR uint32_t g_myID;
RTC_NOINIT_ATTR uint8_t  g_kyber_pk[KYBER_PK_SIZE];
RTC_NOINIT_ATTR uint8_t  g_kyber_sk[KYBER_SK_SIZE];
RTC_NOINIT_ATTR bool     g_kyber_ready;
RTC_NOINIT_ATTR uint8_t  g_x25519_sk[X25519_KEY_SIZE];
RTC_NOINIT_ATTR uint8_t  g_x25519_pk[X25519_KEY_SIZE];
RTC_NOINIT_ATTR bool     g_x25519_ready;

RTC_NOINIT_ATTR PeerSession peers[MAX_PEERS];
RTC_NOINIT_ATTR uint8_t     g_policy;
RTC_NOINIT_ATTR uint32_t    g_blocklist[BLOCKLIST_MAX];
RTC_NOINIT_ATTR uint8_t     g_blocklist_count;
RTC_NOINIT_ATTR uint32_t    g_whitelist[WHITELIST_MAX];
RTC_NOINIT_ATTR uint8_t     g_whitelist_count;
RTC_NOINIT_ATTR uint32_t    g_rtc_magic;
RTC_NOINIT_ATTR uint64_t    g_rtcClockCheckpoint;


uint32_t myID = 0;
SemaphoreHandle_t stateMutex = nullptr;

class StateLock {
public:
    StateLock() : locked(stateMutex && xSemaphoreTakeRecursive(stateMutex, portMAX_DELAY) == pdTRUE) {}
    ~StateLock() { if (locked) xSemaphoreGiveRecursive(stateMutex); }
    explicit operator bool() const { return locked; }

    StateLock(const StateLock&) = delete;
    StateLock& operator=(const StateLock&) = delete;

private:
    bool locked;
};
QueueHandle_t     txQueue    = nullptr;
QueueHandle_t     bleRxQueue = nullptr;
TaskHandle_t      radioTaskHandle = nullptr;
TaskHandle_t      bleTaskHandle   = nullptr;
TaskHandle_t      wifiTaskHandle  = nullptr;

enum class RadioSleepState : uint32_t { Running, Requested, Parked, Failed };
static std::atomic<RadioSleepState> g_radioSleepState{RadioSleepState::Running};
static std::atomic<bool> g_radioRestartRequested{false};
static std::atomic<bool> g_sleepQuiescing{false};
static std::atomic<bool> g_bleCentralBusy{false};

Adafruit_SSD1306  oled(SCREEN_WIDTH, SCREEN_HEIGHT, &Wire, OLED_RST);
static StaticSemaphore_t g_displayMutexStorage;
static SemaphoreHandle_t g_displayMutex = nullptr;
static constexpr uint32_t SOS_ALERT_HOLD_MS = 10000;
static bool g_sosAlertActive = false;
static uint32_t g_sosAlertStartedAt = 0;
static bool g_displayShuttingDown = false;

class DisplayLock {
public:
    DisplayLock() : locked(g_displayMutex && xSemaphoreTake(g_displayMutex, portMAX_DELAY) == pdTRUE) {}
    ~DisplayLock() { if (locked) xSemaphoreGive(g_displayMutex); }
    explicit operator bool() const { return locked; }

    DisplayLock(const DisplayLock&) = delete;
    DisplayLock& operator=(const DisplayLock&) = delete;

private:
    bool locked;
};

AsyncWebServer    server(80);
WiFiUDP           g_udp;

PendingPeer      g_pending[PENDING_MAX];
static Preferences g_authPrefs;
static AuthStore g_authStore;
static uint8_t g_authPublicKey[AUTH_PUB_SIZE];
static bool g_authReady = false;
static bool g_authIdentityCreated = false;
IncomingMessage  rxSlots[RX_SLOT_COUNT];
IncomingMessage  rxReceipts[RX_RECEIPT_COUNT];
OutgoingMessage  outgoing[MAX_OUTGOING];
uint32_t nextOutgoingOrder;
OnionTracker     g_onionTrackers[ONION_TRACKER_SIZE];

RelayReceipt relayReceipts[CACHE_SIZE];
uint8_t relayReceiptIdx = 0;

volatile uint32_t foreign_packets_count = 0;
volatile uint32_t crc_error_count       = 0;
volatile uint8_t  interference_level    = 1;

std::atomic<unsigned long> lastActivity{0};
unsigned long g_plaintextWarnUntil = 0;

bool g_loraReady = false;
std::atomic<bool> g_wifiReady{false};
static std::atomic<bool> g_wifiStaRouteReady{false};
bool g_btReady   = false;
volatile bool g_bleCentralConnected = false;
volatile bool g_bleScanEnabled = true;
uint8_t g_lastRxProto = PROTO_LORA;

BLEServer*         g_bleServer  = nullptr;
BLECharacteristic* g_bleTxChar  = nullptr;
BLECharacteristic* g_bleRxChar  = nullptr;

struct BleCentralLink {
    bool           active;
    BLEClient*     client;
    BLERemoteCharacteristic* txChar;
    BLERemoteCharacteristic* rxChar;
    uint32_t       peerID;
    unsigned long  lastSeen;
};
BleCentralLink g_bleCentrals[BLE_MAX_CENTRALS];

static char g_bleName[24];

#define ONION_BUF (MAX_MESSAGE_BYTES + 128)
static uint8_t s_onionA[ONION_BUF];
static uint8_t s_onionB[ONION_BUF];
static uint8_t s_onionPlain[ONION_BUF];

static AccessCredentials g_accessActive;
static AccessCredentials g_accessStaged;
static bool g_accessReady = false;
static bool g_accessChangesPending = false;
static mbedtls_hmac_drbg_context g_accessRng;
static bool g_accessRngReady = false;
static char g_webCsrfToken[WEB_CSRF_BYTES * 2 + 1];

// ============================================================================
// 6. UTILITY
// ============================================================================
static inline uint32_t nowMs() { return millis(); }

// ESP32-S3's RTC-backed system time continues while millis() restarts at wake.
static uint64_t peerClockMs() {
    timeval tv = {};
    if (gettimeofday(&tv, nullptr) != 0 || tv.tv_sec < 0) return 0;
    return (uint64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
}

static void restorePeerSessions(uint64_t now) {
    const bool clockContinued = now && now >= g_rtcClockCheckpoint;
    for (auto& peer : peers) {
        if (peer.state != PEER_ESTABLISHED || !clockContinued || !peer.last_activity ||
            peer.last_activity > now || now - peer.last_activity >= PEER_SESSION_TIMEOUT_MS) {
            peer = {};
        } else if (now - peer.last_activity >= LASTSEEN_RESET_MS) {
            peer.lastSeenProto = PROTO_LORA;
        }
    }
}

static void restoreRtcState(esp_reset_reason_t reason) {
    const uint64_t now = peerClockMs();
    const bool retained = (reason == ESP_RST_DEEPSLEEP || reason == ESP_RST_SW) && g_rtc_magic == RTC_MAGIC &&
                          g_policy <= POLICY_HYBRID && g_blocklist_count <= BLOCKLIST_MAX &&
                          g_whitelist_count <= WHITELIST_MAX;
    if (retained) {
        restorePeerSessions(now);
        Serial.println("[BOOT] RTC warm: identity restored, peer lifetimes checked");
    } else {
        memset(peers, 0, sizeof(peers));
        memset(g_kyber_pk, 0, sizeof(g_kyber_pk));
        memset(g_kyber_sk, 0, sizeof(g_kyber_sk));
        memset(g_x25519_pk, 0, sizeof(g_x25519_pk));
        memset(g_x25519_sk, 0, sizeof(g_x25519_sk));
        memset(g_blocklist, 0, sizeof(g_blocklist));
        memset(g_whitelist, 0, sizeof(g_whitelist));
        g_myID = 0;
        g_sessionCounter = 0;
        g_policy = POLICY_MANUAL;
        g_blocklist_count = 0;
        g_whitelist_count = 0;
        g_kyber_ready = false;
        g_x25519_ready = false;
        g_rtc_magic = RTC_MAGIC;
        Serial.println("[BOOT] RTC cold: state initialized");
    }
    g_rtcClockCheckpoint = now;
}

static bool credentialsReady() { return g_accessReady; }
static const char* webUsername() { return "admin"; }
static const char* webPassword() { return g_accessReady ? g_accessActive.webPassword : ""; }
static const char* webCsrfToken() { return g_accessReady ? g_webCsrfToken : ""; }

static void credentialsHex(const uint8_t* bytes, size_t count, char* result) {
    constexpr char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < count; i++) {
        result[2 * i] = digits[bytes[i] >> 4];
        result[2 * i + 1] = digits[bytes[i] & 15];
    }
    result[2 * count] = '\0';
}

static bool credentialsSeedRng() {
    // Sample strong hardware entropy before Wi-Fi, BLE or ADC use. Runtime rotation uses the seeded DRBG.
    uint8_t seed[48];
    bootloader_random_enable();
    esp_fill_random(seed, sizeof(seed));
    bootloader_random_disable();
    mbedtls_hmac_drbg_init(&g_accessRng);
    const auto* sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    g_accessRngReady = sha256 && mbedtls_hmac_drbg_seed_buf(&g_accessRng, sha256, seed, sizeof(seed)) == 0;
    mbedtls_platform_zeroize(seed, sizeof(seed));
    return g_accessRngReady;
}

static bool credentialsGeneratePair(AccessCredentials& candidate) {
    uint8_t secrets[2 * ACCESS_PASSWORD_BYTES];
    const bool ok = g_accessRngReady && mbedtls_hmac_drbg_random(&g_accessRng, secrets, sizeof(secrets)) == 0 &&
                    memcmp(secrets, secrets + ACCESS_PASSWORD_BYTES, ACCESS_PASSWORD_BYTES) != 0;
    if (ok) {
        candidate.version = ACCESS_RECORD_VERSION;
        credentialsHex(secrets, ACCESS_PASSWORD_BYTES, candidate.apPassword);
        credentialsHex(secrets + ACCESS_PASSWORD_BYTES, ACCESS_PASSWORD_BYTES, candidate.webPassword);
    }
    mbedtls_platform_zeroize(secrets, sizeof(secrets));
    return ok;
}

static bool staPasswordValid(const char* password) {
    const size_t len = strnlen(password, WPA_PASSPHRASE_LIMIT + 1);
    if (len < 8 || len > WPA_PASSPHRASE_LIMIT) return false;
    for (size_t i = 0; i < len; i++) if (password[i] < ' ' || password[i] > '~') return false;
    return true;
}

static bool credentialsValid(const AccessCredentials& candidate) {
    if (candidate.version != ACCESS_RECORD_VERSION ||
        candidate.apPassword[ACCESS_PASSWORD_HEX] != '\0' || candidate.webPassword[ACCESS_PASSWORD_HEX] != '\0' ||
        strspn(candidate.apPassword, "0123456789ABCDEF") != ACCESS_PASSWORD_HEX ||
        strspn(candidate.webPassword, "0123456789ABCDEF") != ACCESS_PASSWORD_HEX ||
        memcmp(candidate.apPassword, candidate.webPassword, ACCESS_PASSWORD_HEX) == 0) return false;
    for (size_t i = 0; i < STA_CREDENTIAL_LIMIT; i++) {
        const auto& peer = candidate.sta[i];
        if (!peer.peerID) continue;
        if (peer.peerID == BROADCAST_ID || !staPasswordValid(peer.password)) return false;
        for (size_t j = 0; j < i; j++) if (candidate.sta[j].peerID == peer.peerID) return false;
    }
    return true;
}

static esp_err_t credentialsRead(AccessCredentials& record) {
    nvs_handle_t handle;
    esp_err_t result = nvs_open("qorlyn-access", NVS_READONLY, &handle);
    if (result != ESP_OK) return result;
    size_t len = sizeof(record);
    result = nvs_get_blob(handle, "credentials", &record, &len);
    nvs_close(handle);
    if (result == ESP_OK && (len != sizeof(record) || !credentialsValid(record))) return ESP_ERR_INVALID_STATE;
    return result;
}

static bool credentialsWrite(const AccessCredentials& record) {
    if (!credentialsValid(record)) return false;
    nvs_handle_t handle;
    if (nvs_open("qorlyn-access", NVS_READWRITE, &handle) != ESP_OK) return false;
    const bool saved = nvs_set_blob(handle, "credentials", &record, sizeof(record)) == ESP_OK && nvs_commit(handle) == ESP_OK;
    nvs_close(handle);
    return saved;
}

static bool credentialsSetup() {
    if (!credentialsSeedRng()) return false;
    AccessCredentials record = {};
    const esp_err_t result = credentialsRead(record);
    if (result == ESP_ERR_NVS_NOT_FOUND) {
        if (!credentialsGeneratePair(record) || !credentialsWrite(record)) return false;
    } else if (result != ESP_OK) {
        return false;
    }
    uint8_t token[WEB_CSRF_BYTES];
    if (mbedtls_hmac_drbg_random(&g_accessRng, token, sizeof(token)) != 0) {
        mbedtls_platform_zeroize(&record, sizeof(record));
        return false;
    }
    credentialsHex(token, sizeof(token), g_webCsrfToken);
    mbedtls_platform_zeroize(token, sizeof(token));
    g_accessActive = record;
    g_accessStaged = record;
    mbedtls_platform_zeroize(&record, sizeof(record));
    g_accessReady = true;
    return true;
}

static bool credentialsStage(const AccessCredentials& candidate) {
    if (!credentialsWrite(candidate)) return false;
    g_accessStaged = candidate;
    g_accessChangesPending = true;
    return true;
}

static bool credentialsRotate(bool factoryReset) {
    if (!factoryReset && !g_accessReady) return false;
    AccessCredentials candidate = factoryReset ? AccessCredentials{} : g_accessStaged;
    const bool changed = credentialsGeneratePair(candidate) &&
        (!g_accessReady || (strcmp(candidate.apPassword, g_accessActive.apPassword) &&
                           strcmp(candidate.webPassword, g_accessActive.webPassword) &&
                           strcmp(candidate.apPassword, g_accessStaged.apPassword) &&
                           strcmp(candidate.webPassword, g_accessStaged.webPassword)));
    const bool saved = changed && credentialsStage(candidate);
    mbedtls_platform_zeroize(&candidate, sizeof(candidate));
    return saved;
}

static bool staPeerEligible(uint32_t peer) {
    return peer && peer < myID && (peer & 0xffff) != (myID & 0xffff);
}

static const char* staPasswordFor(uint32_t peer) {
    if (!g_accessReady || !staPeerEligible(peer)) return nullptr;
    for (const auto& entry : g_accessActive.sta) if (entry.peerID == peer) return entry.password;
    return nullptr;
}

static bool staHasProvisionedPeer() {
    if (!g_accessReady) return false;
    for (const auto& peer : g_accessActive.sta) if (staPeerEligible(peer.peerID)) return true;
    return false;
}

static bool credentialsSetSta(uint32_t peer, const char* password) {
    if (!g_accessReady || !staPeerEligible(peer) || !staPasswordValid(password)) return false;
    AccessCredentials candidate = g_accessStaged;
    StaCredential* slot = nullptr;
    for (auto& entry : candidate.sta) {
        if (entry.peerID == peer) { slot = &entry; break; }
        if (!entry.peerID && !slot) slot = &entry;
    }
    bool saved = false;
    if (slot) {
        *slot = {};
        slot->peerID = peer;
        memcpy(slot->password, password, strlen(password) + 1);
        saved = credentialsStage(candidate);
    }
    mbedtls_platform_zeroize(&candidate, sizeof(candidate));
    return saved;
}

static bool credentialsForgetSta(uint32_t peer) {
    if (!g_accessReady || !staPeerEligible(peer)) return false;
    AccessCredentials candidate = g_accessStaged;
    bool saved = false;
    for (auto& entry : candidate.sta) {
        if (entry.peerID != peer) continue;
        entry = {};
        saved = credentialsStage(candidate);
        break;
    }
    mbedtls_platform_zeroize(&candidate, sizeof(candidate));
    return saved;
}



static uint8_t DynamicFEC(uint8_t lvl) {
    if (lvl <= 2) return 5;
    if (lvl <= 5) return 6;
    if (lvl <= 8) return 7;
    return 8;
}

static const char* protoName(uint8_t p) {
    switch (p) {
        case PROTO_LORA: return "LoRa";
        case PROTO_WIFI: return "WiFi";
        case PROTO_BT:   return "BT";
        default:         return "?";
    }
}

static const char* peerStateName(PeerState s) {
    switch (s) {
        case PEER_NONE:        return "none";
        case PEER_PENDING_IN:  return "pending-in";
        case PEER_PENDING_OUT: return "pending-out";
        case PEER_ESTABLISHED: return "established";
        default:               return "?";
    }
}

static const char* policyName(uint8_t p) {
    switch (p) {
        case POLICY_AUTO:      return "auto";
        case POLICY_MANUAL:    return "manual";
        case POLICY_WHITELIST: return "whitelist";
        case POLICY_HYBRID:    return "hybrid";
        default:               return "?";
    }
}

static void recalcInterference() {
    uint32_t lvl = (foreign_packets_count / 10) + (crc_error_count / 5);
    if (lvl > 10) lvl = 10;
    if (lvl < 1)  lvl = 1;
    interference_level = (uint8_t)lvl;
}

static uint32_t generateDeviceID() {
    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    uint32_t id = ((uint32_t)mac[2] << 24) | ((uint32_t)mac[3] << 16)
                | ((uint32_t)mac[4] << 8)  | (uint32_t)mac[5];
    if (id == BROADCAST_ID) id ^= 0x1;
    return id;
}

// OLED drawing and alert state are protected by the display mutex.
static void drawUI(const char* status, const char* info, float rssi, float snr) {
    oled.clearDisplay();
    oled.setTextSize(1);
    oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(0, 0);
    oled.printf("ID: %08X", myID);
    oled.setCursor(0, 10);
    oled.print("Pol: ");
    oled.print(policyName(g_policy));
    int nEst = 0, nPend = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peers[i].state == PEER_ESTABLISHED) nEst++;
        else if (peers[i].state == PEER_PENDING_IN || peers[i].state == PEER_PENDING_OUT) nPend++;
    }
    oled.setCursor(0, 22);
    oled.printf("Est:%d Pend:%d", nEst, nPend);
    if (rssi != 0) {
        oled.setCursor(0, 34);
        oled.printf("Sig %.1f dBm SNR %.1f", rssi, snr);
    }
    oled.setCursor(0, 46);
    oled.print(status);
    oled.setCursor(0, 56);
    oled.print(info);
    oled.display();
}

static bool isSosAlertActive(uint32_t now) {
    return g_sosAlertActive && now - g_sosAlertStartedAt < SOS_ALERT_HOLD_MS;
}

static void showSosAlert(const char* info) {
    DisplayLock display;
    if (!display || g_displayShuttingDown) return;
    drawUI("SOS", info, 0, 0);
    g_sosAlertStartedAt = nowMs();
    g_sosAlertActive = true;
}

static void updateUI(const char* status, const char* info, float rssi = 0, float snr = 0) {
    DisplayLock display;
    if (!display || g_displayShuttingDown) return;

    static uint32_t lastDraw = 0;
    static char lastStatus[24] = {0};
    static char lastInfo[24] = {0};
    const uint32_t now = nowMs();
    if (isSosAlertActive(now)) return;

    const bool alertExpired = g_sosAlertActive;
    g_sosAlertActive = false;
    const bool changed = strcmp(status, lastStatus) != 0 || strcmp(info, lastInfo) != 0;
    if (!alertExpired && ((!changed && now - lastDraw < 1000) || now - lastDraw < 200)) return;
    lastDraw = now;
    strncpy(lastStatus, status, sizeof(lastStatus) - 1);
    strncpy(lastInfo, info, sizeof(lastInfo) - 1);
    lastStatus[sizeof(lastStatus) - 1] = '\0';
    lastInfo[sizeof(lastInfo) - 1] = '\0';

    drawUI(status, info, rssi, snr);
}

// ============================================================================
// 7. DEDUP
// ============================================================================
static bool relaySeenRecently(const GPacket& p) {
    const unsigned long now = nowMs();
    for (auto& receipt : relayReceipts) {
        if (!receipt.valid || receipt.senderID != p.senderID || receipt.targetID != p.targetID ||
            receipt.sessionID != p.sessionID || receipt.frameIdx != p.frameIdx || receipt.msgType != p.msgType) continue;
        if (now - receipt.forwardedAt < RELAY_DEDUP_MS) return true;
        receipt.forwardedAt = now;
        return false;
    }
    relayReceipts[relayReceiptIdx] = {true, p.senderID, p.targetID, p.sessionID, p.frameIdx, p.msgType, now};
    relayReceiptIdx = (relayReceiptIdx + 1) % CACHE_SIZE;
    return false;
}

// ============================================================================
// 8. X25519 (ECP-level API)
// ============================================================================
static int x25519_rng(void* ctx, unsigned char* buf, size_t len) {
    (void)ctx;
    esp_fill_random(buf, len);
    return 0;
}

static bool x25519GenKeypair(uint8_t* sk, uint8_t* pk) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) != 0) {
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    mbedtls_mpi d;
    mbedtls_mpi_init(&d);
    if (mbedtls_ecp_gen_privkey(&grp, &d, x25519_rng, NULL) != 0) {
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    mbedtls_ecp_point Q;
    mbedtls_ecp_point_init(&Q);
    if (mbedtls_ecp_mul(&grp, &Q, &d, &grp.G, x25519_rng, NULL) != 0) {
        mbedtls_ecp_point_free(&Q);
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    if (mbedtls_mpi_write_binary(&d, sk, X25519_KEY_SIZE) != 0) {
        mbedtls_ecp_point_free(&Q);
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    if (mbedtls_mpi_write_binary(&Q.X, pk, X25519_KEY_SIZE) != 0) {
        mbedtls_ecp_point_free(&Q);
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return true;
}

static bool x25519Shared(const uint8_t* my_sk, const uint8_t* peer_pk, uint8_t* out) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_group_init(&grp);
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519) != 0) {
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    mbedtls_mpi d;
    mbedtls_mpi_init(&d);
    if (mbedtls_mpi_read_binary(&d, my_sk, X25519_KEY_SIZE) != 0) {
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    mbedtls_ecp_point Q;
    mbedtls_ecp_point_init(&Q);
    if (mbedtls_mpi_read_binary(&Q.X, peer_pk, X25519_KEY_SIZE) != 0) {
        mbedtls_ecp_point_free(&Q);
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    mbedtls_mpi_lset(&Q.Y, 1);
    mbedtls_mpi_lset(&Q.Z, 1);
    mbedtls_ecp_point S;
    mbedtls_ecp_point_init(&S);
    if (mbedtls_ecp_mul(&grp, &S, &d, &Q, x25519_rng, NULL) != 0) {
        mbedtls_ecp_point_free(&S);
        mbedtls_ecp_point_free(&Q);
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    if (mbedtls_mpi_write_binary(&S.X, out, 32) != 0) {
        mbedtls_ecp_point_free(&S);
        mbedtls_ecp_point_free(&Q);
        mbedtls_mpi_free(&d);
        mbedtls_ecp_group_free(&grp);
        return false;
    }
    mbedtls_ecp_point_free(&S);
    mbedtls_ecp_point_free(&Q);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_group_free(&grp);
    return true;
}

static void x25519EnsureKeypair() {
    if (g_x25519_ready) return;
    Serial.println("[X25519] keypair...");
    if (!x25519GenKeypair(g_x25519_sk, g_x25519_pk)) {
        Serial.println("[X25519] FAIL");
        return;
    }
    g_x25519_ready = true;
    Serial.println("[X25519] ready");
}

static bool x25519Encrypt(const uint8_t* shared_key,
                          const uint8_t* aad, size_t aadLen,
                          const uint8_t* plaintext, uint16_t len,
                          uint8_t* out, uint16_t& outLen) {
    if (len + 28 > ONION_BUF) return false;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, shared_key, 256) != 0) {
        mbedtls_gcm_free(&gcm); return false;
    }
    uint8_t iv[12];
    for (int i = 0; i < 12; i++) iv[i] = (uint8_t)esp_random();
    memcpy(out, iv, 12);
    uint8_t tag[16];
    int r = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len,
                                      iv, 12, aad, aadLen,
                                      plaintext, out + 28, 16, tag);
    memcpy(out + 12, tag, 16);
    mbedtls_gcm_free(&gcm);
    if (r != 0) return false;
    outLen = len + 28;
    return true;
}

static bool x25519Decrypt(const uint8_t* shared_key,
                          const uint8_t* aad, size_t aadLen,
                          const uint8_t* in, uint16_t inLen,
                          uint8_t* out, uint16_t& outLen) {
    if (inLen < 28) return false;
    uint16_t clen = inLen - 28;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, shared_key, 256) != 0) {
        mbedtls_gcm_free(&gcm); return false;
    }
    uint8_t iv[12], tag[16];
    memcpy(iv, in, 12);
    memcpy(tag, in + 12, 16);
    int r = mbedtls_gcm_auth_decrypt(&gcm, clen, iv, 12, aad, aadLen,
                                     tag, 16, in + 28, out);
    mbedtls_gcm_free(&gcm);
    if (r != 0) return false;
    outLen = clen;
    return true;
}

// ============================================================================
// 9. CRITTOGRAFIA (Kyber sessions)
// ============================================================================
#define ENC_OVERHEAD 28

static void buildAAD(const GPacket& p, uint8_t* aad, size_t& aadLen) {
    size_t i = 0;
    aad[i++] = p.version;
    aad[i++] = p.flags;
    memcpy(aad + i, &p.senderID, 4);    i += 4;
    memcpy(aad + i, &p.targetID, 4);    i += 4;
    memcpy(aad + i, &p.sessionID, 2);   i += 2;
    aad[i++] = p.msgType;
    aad[i++] = p.frameIdx;
    aad[i++] = p.totalFrames;
    memcpy(aad + i, &p.payloadLen, 2);  i += 2;
    memcpy(aad + i, &p.timestamp, 4);   i += 4;
    memcpy(aad + i, &p.seq, 4);         i += 4;
    aadLen = i;
}

static bool encryptGCM_AAD(const uint8_t* key, const GPacket& p,
                           const uint8_t* plaintext, uint16_t len,
                           uint8_t* outPayload, uint16_t& outLen) {
    if (len + ENC_OVERHEAD > FRAME_PAYLOAD) return false;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) != 0) {
        mbedtls_gcm_free(&gcm); return false;
    }
    uint8_t iv[12];
    for (int i = 0; i < 12; i++) iv[i] = (uint8_t)esp_random();
    memcpy(outPayload, iv, 12);
    uint8_t aad[64]; size_t aadLen = 0;
    buildAAD(p, aad, aadLen);
    uint8_t tag[16];
    int r = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, len,
                                      iv, 12, aad, aadLen,
                                      plaintext, outPayload + ENC_OVERHEAD, 16, tag);
    mbedtls_gcm_free(&gcm);
    if (r != 0) return false;
    memcpy(outPayload + 12, tag, 16);
    outLen = len + ENC_OVERHEAD;
    return true;
}

static bool decryptGCM_AAD(const uint8_t* key, const GPacket& p,
                           const uint8_t* inPayload, uint16_t inLen,
                           uint8_t* outPlain, uint16_t& outLen) {
    if (inLen < ENC_OVERHEAD) return false;
    uint16_t cipherLen = inLen - ENC_OVERHEAD;
    mbedtls_gcm_context gcm;
    mbedtls_gcm_init(&gcm);
    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) != 0) {
        mbedtls_gcm_free(&gcm); return false;
    }
    uint8_t iv[12], tag[16];
    memcpy(iv,  inPayload, 12);
    memcpy(tag, inPayload + 12, 16);
    uint8_t aad[64]; size_t aadLen = 0;
    buildAAD(p, aad, aadLen);
    int r = mbedtls_gcm_auth_decrypt(&gcm, cipherLen, iv, 12, aad, aadLen,
                                     tag, 16, inPayload + ENC_OVERHEAD, outPlain);
    mbedtls_gcm_free(&gcm);
    if (r != 0) return false;
    outLen = cipherLen;
    return true;
}

// ============================================================================
// 10. KYBER
// ============================================================================
static bool authIdentityKey(bool generate) {
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_mpi scalar;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    mbedtls_mpi_init(&scalar);
    int result = mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1);
    if (!result && generate) {
        result = mbedtls_ecp_gen_keypair(&group, &scalar, &point, x25519_rng, nullptr);
        if (!result) result = mbedtls_mpi_write_binary(&scalar, g_authStore.privateKey, AUTH_SCALAR_SIZE);
    } else if (!result) {
        result = mbedtls_mpi_read_binary(&scalar, g_authStore.privateKey, AUTH_SCALAR_SIZE);
        if (!result) result = mbedtls_ecp_check_privkey(&group, &scalar);
        if (!result) result = mbedtls_ecp_mul(&group, &point, &scalar, &group.G, x25519_rng, nullptr);
    }
    size_t written = 0;
    if (!result) result = mbedtls_ecp_point_write_binary(&group, &point, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                                        &written, g_authPublicKey, AUTH_PUB_SIZE);
    mbedtls_mpi_free(&scalar);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return !result && written == AUTH_PUB_SIZE;
}

static bool authCommitStore() {
    if (g_authPrefs.putBytes("state", &g_authStore, sizeof(g_authStore)) == sizeof(g_authStore)) return true;
    g_authReady = false;
    Serial.println("[AUTH] NVS write failed; authentication unavailable");
    return false;
}

static bool authLoadStore() {
    if (!g_authPrefs.begin("q-auth-v1", false)) return false;
    if (!g_authPrefs.isKey("state")) {
        g_authIdentityCreated = authIdentityKey(true) && authCommitStore();
        return g_authIdentityCreated;
    }
    if (g_authPrefs.getBytesLength("state") != sizeof(g_authStore) ||
        g_authPrefs.getBytes("state", &g_authStore, sizeof(g_authStore)) != sizeof(g_authStore)) return false;
    for (size_t i = 0; i < AUTH_PIN_LIMIT; i++) {
        const AuthPin& pin = g_authStore.pins[i];
        if (!pin.peerID) continue;
        if (pin.peerID == BROADCAST_ID || pin.identity[0] != 4) return false;
        for (size_t j = 0; j < i; j++) if (g_authStore.pins[j].peerID == pin.peerID) return false;
    }
    return authIdentityKey(false);
}

static AuthPin* authPinFor(uint32_t peer) {
    if (!peer) return nullptr;
    for (auto& pin : g_authStore.pins) if (pin.peerID == peer) return &pin;
    return nullptr;
}

static AuthPinState authCheckPin(uint32_t peer, const uint8_t* identity) {
    const AuthPin* pin = authPinFor(peer);
    if (!pin) return AuthPinState::Unknown;
    return memcmp(pin->identity, identity, AUTH_PUB_SIZE) == 0 ? AuthPinState::Match : AuthPinState::Changed;
}

static bool authFingerprint(const uint8_t* identity, char* out) {
    uint8_t hash[AUTH_HASH_SIZE];
    if (mbedtls_sha256(identity, AUTH_PUB_SIZE, hash, 0) != 0) return false;
    const char digits[] = "0123456789ABCDEF";
    for (size_t i = 0; i < sizeof(hash); i++) {
        out[2 * i] = digits[hash[i] >> 4];
        out[2 * i + 1] = digits[hash[i] & 15];
    }
    out[2 * sizeof(hash)] = '\0';
    return true;
}

static bool authFingerprintMatches(const uint8_t* identity, const char* expected) {
    char actual[2 * AUTH_HASH_SIZE + 1];
    if (!expected || strlen(expected) != sizeof(actual) - 1 || !authFingerprint(identity, actual)) return false;
    for (size_t i = 0; i < sizeof(actual) - 1; i++) {
        const char c = expected[i];
        if ((c >= 'a' && c <= 'f' ? c - 'a' + 'A' : c) != actual[i]) return false;
    }
    return true;
}

static bool authTranscriptHash(uint8_t role, uint32_t sender, uint32_t target,
                               const void* body, size_t len, uint8_t* hash) {
    const uint8_t prefix[] = {
        'Q', 'o', 'r', 'l', 'y', 'n', '-', 'A', 'U', 'T', 'H', G_VERSION, AUTH_VERSION, role,
        (uint8_t)(sender >> 24), (uint8_t)(sender >> 16), (uint8_t)(sender >> 8), (uint8_t)sender,
        (uint8_t)(target >> 24), (uint8_t)(target >> 16), (uint8_t)(target >> 8), (uint8_t)target
    };
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    const bool ok = !mbedtls_sha256_starts(&ctx, 0) && !mbedtls_sha256_update(&ctx, prefix, sizeof(prefix)) &&
                    !mbedtls_sha256_update(&ctx, (const uint8_t*)body, len) && !mbedtls_sha256_finish(&ctx, hash);
    mbedtls_sha256_free(&ctx);
    return ok;
}

static bool authSign(uint8_t role, uint32_t target, void* message, size_t len) {
    uint8_t hash[AUTH_HASH_SIZE];
    if (!g_authReady || len < AUTH_SIG_SIZE ||
        !authTranscriptHash(role, myID, target, message, len - AUTH_SIG_SIZE, hash)) return false;
    uint8_t* signature = (uint8_t*)message + len - AUTH_SIG_SIZE;
    mbedtls_ecp_group group;
    mbedtls_mpi scalar, r, s;
    mbedtls_ecp_group_init(&group);
    mbedtls_mpi_init(&scalar);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    const bool ok = !mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) &&
                    !mbedtls_mpi_read_binary(&scalar, g_authStore.privateKey, AUTH_SCALAR_SIZE) &&
                    !mbedtls_ecdsa_sign(&group, &r, &s, &scalar, hash, sizeof(hash), x25519_rng, nullptr) &&
                    !mbedtls_mpi_write_binary(&r, signature, AUTH_SCALAR_SIZE) &&
                    !mbedtls_mpi_write_binary(&s, signature + AUTH_SCALAR_SIZE, AUTH_SCALAR_SIZE);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&scalar);
    mbedtls_ecp_group_free(&group);
    return ok;
}

static bool authVerify(const GPacket& frame, const void* message, size_t len, const uint8_t* identity) {
    uint8_t hash[AUTH_HASH_SIZE];
    if (len < AUTH_SIG_SIZE || identity[0] != 4 || !authTranscriptHash(frame.msgType, frame.senderID, frame.targetID,
                                                message, len - AUTH_SIG_SIZE, hash)) return false;
    const uint8_t* signature = (const uint8_t*)message + len - AUTH_SIG_SIZE;
    mbedtls_ecp_group group;
    mbedtls_ecp_point point;
    mbedtls_mpi r, s;
    mbedtls_ecp_group_init(&group);
    mbedtls_ecp_point_init(&point);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    const bool ok = !mbedtls_ecp_group_load(&group, MBEDTLS_ECP_DP_SECP256R1) &&
                    !mbedtls_ecp_point_read_binary(&group, &point, identity, AUTH_PUB_SIZE) &&
                    !mbedtls_ecp_check_pubkey(&group, &point) &&
                    !mbedtls_mpi_read_binary(&r, signature, AUTH_SCALAR_SIZE) &&
                    !mbedtls_mpi_read_binary(&s, signature + AUTH_SCALAR_SIZE, AUTH_SCALAR_SIZE) &&
                    !mbedtls_ecdsa_verify(&group, hash, sizeof(hash), &point, &r, &s);
    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&point);
    mbedtls_ecp_group_free(&group);
    return ok;
}

static bool authHmac(uint8_t purpose, const uint8_t* shared, const uint8_t* transcript, uint8_t* out) {
    uint8_t input[12 + AUTH_HASH_SIZE] = {'Q', 'o', 'r', 'l', 'y', 'n', '-', 'K', 'D', 'F', AUTH_VERSION, purpose};
    memcpy(input + 12, transcript, AUTH_HASH_SIZE);
    const auto* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return md && mbedtls_md_hmac(md, shared, AUTH_HASH_SIZE, input, sizeof(input), out) == 0;
}

static void kyberEnsureKeypair() {
    if (g_kyber_ready) return;
    Serial.println("[KYBER] keypair...");
    if (pqc_kyber512_keypair(g_kyber_pk, g_kyber_sk) != 0) return;
    g_kyber_ready = true;
    Serial.println("[KYBER] ready");
}

// ============================================================================
// 11. PEER
// ============================================================================
static PeerSession* peerFind(uint32_t id) {
    for (int i = 0; i < MAX_PEERS; i++)
        if (peers[i].state != PEER_NONE && peers[i].peerID == id) return &peers[i];
    return nullptr;
}

static void peerForget(uint32_t id) {
    PeerSession* p = peerFind(id);
    if (p) memset(p, 0, sizeof(PeerSession));
    PendingPeer* pp = nullptr;
    for (int i = 0; i < PENDING_MAX; i++)
        if (g_pending[i].active && g_pending[i].peerID == id) { pp = &g_pending[i]; break; }
    if (pp) memset(pp, 0, sizeof(PendingPeer));
}

static int countEstablished() {
    int n = 0;
    for (int i = 0; i < MAX_PEERS; i++)
        if (peers[i].state == PEER_ESTABLISHED) n++;
    return n;
}

static bool isBlocked(uint32_t id) {
    for (uint8_t i = 0; i < g_blocklist_count; i++)
        if (g_blocklist[i] == id) return true;
    return false;
}

static bool addBlocklist(uint32_t id) {
    if (isBlocked(id)) return true;
    if (g_blocklist_count >= BLOCKLIST_MAX) return false;
    g_blocklist[g_blocklist_count++] = id;
    return true;
}

static bool removeBlocklist(uint32_t id) {
    for (uint8_t i = 0; i < g_blocklist_count; i++) {
        if (g_blocklist[i] == id) {
            g_blocklist[i] = g_blocklist[g_blocklist_count - 1];
            g_blocklist_count--;
            return true;
        }
    }
    return false;
}

static bool isWhitelisted(uint32_t id) {
    for (uint8_t i = 0; i < g_whitelist_count; i++)
        if (g_whitelist[i] == id) return true;
    return false;
}

static bool addWhitelist(uint32_t id) {
    if (isWhitelisted(id)) return true;
    if (g_whitelist_count >= WHITELIST_MAX) return false;
    g_whitelist[g_whitelist_count++] = id;
    return true;
}

static bool removeWhitelist(uint32_t id) {
    for (uint8_t i = 0; i < g_whitelist_count; i++) {
        if (g_whitelist[i] == id) {
            g_whitelist[i] = g_whitelist[g_whitelist_count - 1];
            g_whitelist_count--;
            return true;
        }
    }
    return false;
}

static PendingPeer* pendingFind(uint32_t id) {
    for (int i = 0; i < PENDING_MAX; i++)
        if (g_pending[i].active && g_pending[i].peerID == id) return &g_pending[i];
    return nullptr;
}

static PendingPeer* pendingAlloc() {
    for (int i = 0; i < PENDING_MAX; i++)
        if (!g_pending[i].active) return &g_pending[i];
    return nullptr;
}

static void pendingFree(uint32_t id) {
    PendingPeer* p = pendingFind(id);
    if (p) mbedtls_platform_zeroize(p, sizeof(*p));
}

static void peersSweep() {
    if (xSemaphoreTakeRecursive(stateMutex, portMAX_DELAY) != pdTRUE) return;
    const uint32_t uptime = nowMs();
    const uint64_t t = peerClockMs();
    const bool validClock = t && t >= g_rtcClockCheckpoint;
    g_rtcClockCheckpoint = t;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peers[i].state == PEER_NONE) continue;
        if (!validClock || !peers[i].last_activity || peers[i].last_activity > t) {
            pendingFree(peers[i].peerID);
            peers[i] = {};
            continue;
        }

        // Reset lastSeenProto se inattivo da troppo (peer potrebbe essere su altro proto)
        if ((t - peers[i].last_activity) > LASTSEEN_RESET_MS
            && peers[i].lastSeenProto != PROTO_LORA) {
            peers[i].lastSeenProto = PROTO_LORA;
        }

        if (peers[i].state == PEER_ESTABLISHED && (t - peers[i].last_activity >= PEER_SESSION_TIMEOUT_MS)) {
            memset(&peers[i], 0, sizeof(PeerSession));
        }
        if ((peers[i].state == PEER_PENDING_IN || peers[i].state == PEER_PENDING_OUT)
            && (t - peers[i].last_activity > PENDING_TIMEOUT)) {
            pendingFree(peers[i].peerID);
            memset(&peers[i], 0, sizeof(PeerSession));
        }
    }
    for (int i = 0; i < PENDING_MAX; i++) {
        if (g_pending[i].active && (uptime - g_pending[i].since > PENDING_TIMEOUT))
            pendingFree(g_pending[i].peerID);
    }
    xSemaphoreGiveRecursive(stateMutex);
}

// ============================================================================
// 12. HEADER / OUTGOING
// ============================================================================
static void buildHeader(GPacket& p, GMessageType type, uint32_t target,
                        uint8_t totalFrames, uint8_t frameIdx,
                        uint16_t payloadLen, uint8_t flags,
                        uint16_t sessionID, uint32_t seq,
                        uint8_t ttl = DEFAULT_TTL) {
    memset(&p, 0, sizeof(p));
    p.stx = STX_BYTE;
    p.version = G_VERSION;
    p.flags = flags;
    p.senderID = myID;
    p.targetID = target;
    p.sessionID = sessionID;
    p.msgType = (uint8_t)type;
    p.ttl = ttl;
    p.frameIdx = frameIdx;
    p.totalFrames = totalFrames;
    p.payloadLen = payloadLen;
    p.timestamp = nowMs() / 1000;
    p.seq = seq;
    p.originProto = PROTO_LORA;
    p.etx = ETX_BYTE;
}

static OutgoingMessage* outgoingAlloc() {
    for (int i = 0; i < MAX_OUTGOING; i++)
        if (!outgoing[i].active) return &outgoing[i];
    return nullptr;
}

static void outgoingFree(OutgoingMessage* o) { if (o) memset(o, 0, sizeof(OutgoingMessage)); }

static bool transmitFrame(GPacket& p);
static bool enqueueTx(const GPacket& p);

static uint8_t frameMaskFor(uint8_t count) {
    return (1u << count) - 1;
}

static void reportOutgoing(const GPacket& p, DeliveryState state) {
    if (p.msgType == MSG_ONION) {
        reportDelivery(DeliveryKind::OnionHop, state, p.targetID, p.sessionID);
    } else if (p.msgType == MSG_CHAT || p.msgType == MSG_SOS_MEDIC) {
        const DeliveryKind kind = p.targetID == BROADCAST_ID ? DeliveryKind::Broadcast : DeliveryKind::Direct;
        reportDelivery(kind, state, p.targetID, p.sessionID);
    }
}

static bool hasEarlierEncryptedSend(const OutgoingMessage& message) {
    const GPacket& first = message.frames[0];
    if (!(first.flags & FLAG_ENCRYPTED)) return false;
    for (const auto& other : outgoing) {
        if (other.active && (other.frames[0].flags & FLAG_ENCRYPTED) && other.frames[0].targetID == first.targetID &&
            (int32_t)(other.order - message.order) < 0) return true;
    }
    return false;
}

static void outgoingSubmit(OutgoingMessage& message, uint8_t mask) {
    for (uint8_t index = 0; index < message.totalFrames; index++) {
        const uint8_t bit = 1u << index;
        if (!(mask & bit)) continue;
        // Routing may change, but retries retain the original authenticated fields and payload.
        GPacket packet = message.frames[index];
        if (transmitFrame(packet)) message.submittedMask |= bit;
    }
    message.started = true;
    message.lastSend = nowMs();
}

static void outgoingActivate(OutgoingMessage& message, uint8_t totalFrames) {
    message.active = true;
    message.order = nextOutgoingOrder++;
    message.totalFrames = totalFrames;
    reportOutgoing(message.frames[0], DeliveryState::Pending);
    if (!hasEarlierEncryptedSend(message)) outgoingSubmit(message, frameMaskFor(totalFrames));
}

static SendResult outgoingStartPacket(const GPacket& packet) {
    OutgoingMessage* message = outgoingAlloc();
    if (!message) return SendResult::QueueFull;
    message->frames[0] = packet;
    outgoingActivate(*message, 1);
    return SendResult::Accepted;
}

static SendResult outgoingStart(GMessageType type, uint32_t target,
                                const uint8_t* data, uint16_t len,
                                uint8_t extraFlags, bool needAck = true) {
    if (len > MAX_MESSAGE_BYTES) return SendResult::TooLong;
    const bool reliable = target != BROADCAST_ID && needAck;
    OutgoingMessage* message = reliable ? outgoingAlloc() : nullptr;
    if (reliable && !message) return SendResult::QueueFull;

    uint8_t flags = extraFlags;
    if (target == BROADCAST_ID) flags |= FLAG_BROADCAST;
    else if (reliable) flags |= FLAG_ACK_REQ;
    const uint16_t session = ++g_sessionCounter;
    const uint8_t totalFrames = len == 0 ? 1 : (len + FRAME_PAYLOAD - 1) / FRAME_PAYLOAD;
    bool submitted = true;
    GPacket packet;
    for (uint8_t index = 0; index < totalFrames; index++) {
        const uint16_t offset = index * FRAME_PAYLOAD;
        const uint16_t payloadLen = min<uint16_t>(FRAME_PAYLOAD, len - offset);
        buildHeader(packet, type, target, totalFrames, index, payloadLen, flags, session, ++g_sessionCounter);
        if (payloadLen) memcpy(packet.payload, data + offset, payloadLen);
        if (message) message->frames[index] = packet;
        else if (!transmitFrame(packet)) submitted = false;
    }
    if (message) outgoingActivate(*message, totalFrames);
    else reportOutgoing(packet, submitted ? DeliveryState::SentToTransport : DeliveryState::TransportFailed);
    return submitted ? SendResult::Accepted : SendResult::Unavailable;
}

static void outgoingHandleAck(const GPacket& frame, const uint8_t* data, uint16_t len) {
    if (frame.targetID != myID || frame.senderID == 0 || frame.senderID == BROADCAST_ID ||
        frame.totalFrames != 1 || frame.frameIdx != 0 || len != 4 || data[3] != 0) return;
    const uint16_t session = (data[0] << 8) | data[1];
    const uint8_t ackMask = data[2];
    if (!ackMask) return;

    for (auto& message : outgoing) {
        if (!message.active || !message.started) continue;
        const GPacket& first = message.frames[0];
        if (first.sessionID != session || first.targetID != frame.senderID) continue;
        if (ackMask & ~message.submittedMask) return;
        message.ackedMask |= ackMask;
        if (message.ackedMask == frameMaskFor(message.totalFrames)) {
            reportOutgoing(first, DeliveryState::Acknowledged);
            outgoingFree(&message);
        }
        return;
    }
}

static void outgoingTick() {
    for (auto& message : outgoing) {
        if (!message.active) continue;
        const uint8_t need = frameMaskFor(message.totalFrames);
        if (!message.started) {
            if (!hasEarlierEncryptedSend(message)) outgoingSubmit(message, need);
            continue;
        }
        if (nowMs() - message.lastSend < ACK_TIMEOUT_MS) continue;
        if (message.retries >= ACK_MAX_RETRIES) {
            const DeliveryState state = message.submittedMask == need ? DeliveryState::TimedOut : DeliveryState::TransportFailed;
            reportOutgoing(message.frames[0], state);
            outgoingFree(&message);
            continue;
        }
        ++message.retries;
        outgoingSubmit(message, need & ~message.ackedMask);
    }
}

// ============================================================================
// 13. REASSEMBLY
// ============================================================================
static bool validFragment(const GPacket& p) {
    if (p.senderID == 0 || p.senderID == BROADCAST_ID || p.targetID == 0 ||
        p.totalFrames == 0 || p.totalFrames > MAX_FRAMES || p.frameIdx >= p.totalFrames ||
        p.payloadLen > FRAME_PAYLOAD) return false;
    if (p.frameIdx + 1 < p.totalFrames && p.payloadLen != FRAME_PAYLOAD) return false;
    if (p.totalFrames > 1 && p.payloadLen == 0) return false;
    if ((p.flags & FLAG_ENCRYPTED) && (p.totalFrames != 1 || p.payloadLen < ENC_OVERHEAD ||
        p.targetID == BROADCAST_ID || (p.msgType != MSG_CHAT && p.msgType != MSG_SOS_MEDIC))) return false;
    return true;
}

static IncomingMessage* rxFind(IncomingMessage* entries, size_t count, const GPacket& p) {
    for (size_t i = 0; i < count; i++) {
        auto& entry = entries[i];
        if (entry.active && entry.senderID == p.senderID && entry.targetID == p.targetID &&
            entry.sessionID == p.sessionID) return &entry;
    }
    return nullptr;
}

static IncomingMessage* rxFree(IncomingMessage* entries, size_t count) {
    for (size_t i = 0; i < count; i++) if (!entries[i].active) return &entries[i];
    return nullptr;
}

static bool fragmentMatches(const IncomingMessage& entry, const GPacket& p) {
    if (entry.msgType != p.msgType || entry.flags != p.flags || entry.totalFrames != p.totalFrames) return false;
    if ((p.flags & FLAG_ENCRYPTED) && (entry.encryptedSeq != p.seq || entry.encryptedTimestamp != p.timestamp))
        return false;
    if (!(entry.frameMask & (1u << p.frameIdx))) return true;
    return entry.frameLens[p.frameIdx] == p.payloadLen &&
           memcmp(entry.data + p.frameIdx * FRAME_PAYLOAD, p.payload, p.payloadLen) == 0;
}

static void rxSlotsSweep() {
    const unsigned long now = nowMs();
    for (auto& slot : rxSlots) {
        if (slot.active && now - slot.lastUpdate >= RX_SESSION_TIMEOUT) slot.active = false;
    }
    for (auto& receipt : rxReceipts) {
        if (receipt.active && now - receipt.lastUpdate >= RX_RECEIPT_TIMEOUT) receipt.active = false;
    }
}

static bool protoReady(ProtoType p);
static ProtoType selectProtoFor(uint32_t target);
static bool sendVia(ProtoType proto, const GPacket& p);

// ACK via stesso proto d'ingresso (fix handshake via BLE)
static void sendAckBitmap(uint32_t target, uint16_t session, uint8_t mask) {
    if (!mask || target == BROADCAST_ID) return;
    uint8_t payload[4];
    payload[0] = (session >> 8) & 0xFF;
    payload[1] = session & 0xFF;
    payload[2] = mask;
    payload[3] = 0;
    GPacket p;
    const uint16_t ackSession = ++g_sessionCounter;
    buildHeader(p, MSG_ACK, target, 1, 0, 4, FLAG_RELAY_OK, ackSession, ++g_sessionCounter);
    memcpy(p.payload, payload, 4);
    ProtoType useProto = (ProtoType)g_lastRxProto;
    p.originProto = (uint8_t)useProto;
    if (!protoReady(useProto) || !sendVia(useProto, p)) transmitFrame(p);
}

static ReceiveResult processFinalMessage(GPacket& frame, uint8_t* data, uint16_t len);

static void handlePacketReassembly(GPacket& p) {
    if (!validFragment(p)) return;
    const bool needsAck = p.targetID == myID && (p.flags & FLAG_ACK_REQ);
    const uint8_t need = frameMaskFor(p.totalFrames);
    if (const auto* receipt = rxFind(rxReceipts, RX_RECEIPT_COUNT, p)) {
        if (needsAck && fragmentMatches(*receipt, p)) sendAckBitmap(p.senderID, p.sessionID, receipt->frameMask);
        return;
    }

    IncomingMessage* slot = rxFind(rxSlots, RX_SLOT_COUNT, p);
    if (slot) {
        if (!fragmentMatches(*slot, p)) return;
    } else {
        slot = rxFree(rxSlots, RX_SLOT_COUNT);
        if (!slot) return;
        *slot = {};
        slot->active = true;
        slot->senderID = p.senderID;
        slot->targetID = p.targetID;
        slot->sessionID = p.sessionID;
        slot->msgType = p.msgType;
        slot->flags = p.flags;
        slot->totalFrames = p.totalFrames;
        slot->encryptedSeq = p.seq;
        slot->encryptedTimestamp = p.timestamp;
    }

    const uint8_t bit = 1u << p.frameIdx;
    if (!(slot->frameMask & bit)) {
        memcpy(slot->data + p.frameIdx * FRAME_PAYLOAD, p.payload, p.payloadLen);
        slot->frameLens[p.frameIdx] = p.payloadLen;
        slot->totalPayloadLen += p.payloadLen;
        slot->frameMask |= bit;
        slot->lastUpdate = nowMs();
        if (slot->frameMask == need) slot->completionFrame = p.frameIdx;
    }
    if (slot->frameMask != need) {
        if (needsAck) sendAckBitmap(p.senderID, p.sessionID, slot->frameMask);
        return;
    }

    // Keep a receipt before acknowledging completion, including when the final ACK is lost.
    IncomingMessage* receipt = rxFree(rxReceipts, RX_RECEIPT_COUNT);
    const ReceiveResult result = receipt ? processFinalMessage(p, slot->data, slot->totalPayloadLen)
                                         : ReceiveResult::RetryLater;
    if (result == ReceiveResult::Accepted) {
        *receipt = *slot;
        receipt->lastUpdate = nowMs();
        slot->active = false;
        if (needsAck) sendAckBitmap(p.senderID, p.sessionID, need);
    } else if (result == ReceiveResult::Rejected || !needsAck) {
        slot->active = false;
    } else {
        // The last fragment is the sender's signal to retry acceptance of the assembled message.
        sendAckBitmap(p.senderID, p.sessionID, need & ~(1u << slot->completionFrame));
    }
}

// ============================================================================
// 14. TRASPORTO LoRa
// ============================================================================
static void radioTransmitBlocking(const GPacket& p) {
    uint32_t start = nowMs();
    while (digitalRead(LORA_BUSY) == HIGH && (nowMs() - start) < 500) delay(1);
    radio.standby();
    delay(20);
    int st = radio.transmit((uint8_t*)&p, sizeof(GPacket));
    if (st != RADIOLIB_ERR_NONE)
        Serial.printf("[TX-LoRa] err=%d target=%08X session=%u frame=%u\n", st, p.targetID,
                      (unsigned)p.sessionID, (unsigned)p.frameIdx);
    delay(20);
    radio.startReceive();
}

static bool enqueueTx(const GPacket& p) {
    TxRequest r; r.packet = p;
    return txQueue && !g_sleepQuiescing.load() && xQueueSend(txQueue, &r, 0) == pdTRUE;
}

static void handleReceivedPacketFromProto(GPacket& p, ProtoType src);

static void radioTask(void*) {
    TxRequest req;
    for (;;) {
        const RadioSleepState sleepState = g_radioSleepState.load();
        if (sleepState == RadioSleepState::Requested) {
            // startReceive() uses continuous RX and routes RX_DONE to DIO1.
            // If a packet has just arrived, resume normal processing instead of clearing its IRQ.
            const bool parked = g_loraReady && txQueue && !uxQueueMessagesWaiting(txQueue) &&
                                digitalRead(RADIO_DIO1_PIN) == LOW && radio.startReceive() == RADIOLIB_ERR_NONE;
            RadioSleepState expected = RadioSleepState::Requested;
            g_radioSleepState.compare_exchange_strong(expected, parked ? RadioSleepState::Parked : RadioSleepState::Failed);
        } else if (sleepState == RadioSleepState::Running) {
            if (g_radioRestartRequested.exchange(false)) {
                int st = radio.standby();
                if (st == RADIOLIB_ERR_NONE) st = radio.startReceive();
                Serial.printf("[RADIO] restart RX: %d\n", st);
            }
            if (g_loraReady && digitalRead(RADIO_DIO1_PIN) == HIGH) {
                GPacket p = {};
                const size_t len = radio.getPacketLength();
                const int st = radio.readData((uint8_t*)&p, sizeof(GPacket));
                if (st == RADIOLIB_ERR_NONE && len == sizeof(GPacket) &&
                    p.stx == STX_BYTE && p.etx == ETX_BYTE && p.version == G_VERSION) {
                    StateLock state;
                    if (state) handleReceivedPacketFromProto(p, PROTO_LORA);
                } else {
                    ++crc_error_count;
                    if (st != RADIOLIB_ERR_NONE) radio.startReceive();
                }
            }
            if (g_loraReady && txQueue && !g_sleepQuiescing.load() && xQueueReceive(txQueue, &req, 0) == pdTRUE)
                radioTransmitBlocking(req.packet);
        }
        recalcInterference();
        vTaskDelay(pdMS_TO_TICKS(2));
    }
}

// ============================================================================
// 15. TRASPORTO WiFi (STA + AP + discovery)
// ============================================================================
enum class WifiStaState : uint8_t { Waiting, Scanning, Connecting, Connected };
enum class WifiScanResult : uint8_t { Idle, Pending, Complete, Failed };

static const IPAddress WIFI_AP_MASK(255, 255, 255, 0);
static WifiStaState g_wifiStaState = WifiStaState::Waiting;
static std::atomic<WifiScanResult> g_wifiStaScanResult{WifiScanResult::Idle};
static std::atomic<bool> g_wifiStaEnabled{false};
static uint32_t g_wifiStaSince = 0;
static uint32_t g_wifiStaWaitMs = 0;
static uint32_t g_wifiStaPeer = 0;
static uint32_t g_wifiStaFailedPeer = 0;
static bool g_wifiStaDeferredForClients = false;

static IPAddress wifiApAddress(uint32_t id) {
    return IPAddress(10, (id >> 8) & 0xff, id & 0xff, 1);
}

static IPAddress wifiBroadcastFor(IPAddress ip, IPAddress mask) {
    return IPAddress(ip[0] | ~mask[0], ip[1] | ~mask[1],
                     ip[2] | ~mask[2], ip[3] | ~mask[3]);
}

static bool wifiSendTo(const GPacket& p, IPAddress address) {
    if (!g_udp.beginPacket(address, UDP_DATA_PORT)) return false;
    const size_t written = g_udp.write((const uint8_t*)&p, sizeof(GPacket));
    const bool sent = g_udp.endPacket() != 0;
    return written == sizeof(GPacket) && sent;
}

static bool wifiSend(const GPacket& p) {
    StateLock state;
    if (!state || !g_wifiReady || g_sleepQuiescing.load()) return false;
    bool sent = false;
    if (g_wifiStaRouteReady.load() && WiFi.status() == WL_CONNECTED) {
        sent = wifiSendTo(p, wifiBroadcastFor(WiFi.localIP(), WiFi.subnetMask()));
    }
    if (WiFi.getMode() & WIFI_MODE_AP) {
        if (wifiSendTo(p, wifiBroadcastFor(WiFi.softAPIP(), WIFI_AP_MASK))) sent = true;
    }
    return sent;
}

static void wifiDataTick() {
    StateLock state;
    if (!state || !g_wifiReady || g_sleepQuiescing.load()) return;
    int sz = g_udp.parsePacket();
    if (sz < (int)sizeof(GPacket)) return;
    GPacket p;
    int n = g_udp.read((char*)&p, sizeof(GPacket));
    if (n == (int)sizeof(GPacket) &&
        p.stx == STX_BYTE && p.etx == ETX_BYTE && p.version == G_VERSION) {
        if (p.senderID != myID) handleReceivedPacketFromProto(p, PROTO_WIFI);
    }
}

// The event task only publishes the result. The main task owns the scan and its result list.
static void wifiStaScanDone(arduino_event_id_t, arduino_event_info_t info) {
    WifiScanResult expected = WifiScanResult::Pending;
    const WifiScanResult result = info.wifi_scan_done.status == 0 ? WifiScanResult::Complete : WifiScanResult::Failed;
    g_wifiStaScanResult.compare_exchange_strong(expected, result);
}

static void wifiSetup() {
    if (!credentialsReady()) return;  // Fail closed: there is no fallback AP password.
    WiFi.persistent(false);
    WiFi.onEvent(wifiStaScanDone, ARDUINO_EVENT_WIFI_SCAN_DONE);
    const IPAddress apAddress = wifiApAddress(myID);
    char ssid[sizeof(WIFI_SSID_PREFIX) + 8];
    snprintf(ssid, sizeof(ssid), "%s%08X", WIFI_SSID_PREFIX, (unsigned)myID);
    if (!WiFi.mode(WIFI_AP_STA) || !WiFi.softAPConfig(apAddress, apAddress, WIFI_AP_MASK) ||
        !WiFi.softAP(ssid, g_accessActive.apPassword, WIFI_MESH_CHANNEL)) {
        Serial.println("[WiFi] AP setup failed");
        return;
    }
    WiFi.setSleep(false);
    WiFi.setAutoReconnect(false);
    Serial.printf("[WiFi] AP %s channel=%u Web UI http://%s\n", ssid, (unsigned)WIFI_MESH_CHANNEL,
                  WiFi.softAPIP().toString().c_str());
    if (!g_udp.begin(UDP_DATA_PORT)) {
        Serial.printf("[WiFi] UDP data port %d unavailable\n", UDP_DATA_PORT);
        return;
    }
    g_wifiReady.store(true);
    Serial.printf("[WiFi] UDP data port %d ready\n", UDP_DATA_PORT);
}

static void wifiStaSchedule(uint32_t now, uint32_t delayMs) {
    g_wifiStaState = WifiStaState::Waiting;
    g_wifiStaSince = now;
    g_wifiStaWaitMs = delayMs;
    g_wifiStaDeferredForClients = false;
    g_wifiStaRouteReady.store(false);
}

static void wifiStaStart() {
    wifiStaSchedule(nowMs(), WIFI_STA_START_DELAY_MS);
    g_wifiStaEnabled.store(g_wifiReady.load() && staHasProvisionedPeer());
}

static uint32_t wifiStaPeerID(const wifi_ap_record_t& record) {
    const char* ssid = reinterpret_cast<const char*>(record.ssid);
    constexpr size_t prefixLen = sizeof(WIFI_SSID_PREFIX) - 1;
    if (record.primary != WIFI_MESH_CHANNEL ||
        (record.authmode != WIFI_AUTH_WPA2_PSK && record.authmode != WIFI_AUTH_WPA_WPA2_PSK &&
         record.authmode != WIFI_AUTH_WPA2_WPA3_PSK && record.authmode != WIFI_AUTH_WPA3_PSK) ||
        strncmp(ssid, WIFI_SSID_PREFIX, prefixLen) != 0 ||
        strnlen(ssid, sizeof(record.ssid)) != prefixLen + 8 ||
        strspn(ssid + prefixLen, "0123456789abcdefABCDEF") != 8) return 0;

    const uint32_t peer = strtoul(ssid + prefixLen, nullptr, 16);
    // An eligible lower-ID peer must also have a locally provisioned password.
    return staPasswordFor(peer) ? peer : 0;
}

static uint32_t wifiStaSelect(wifi_ap_record_t& best) {
    uint16_t count = 0;
    if (esp_wifi_scan_get_ap_num(&count) != ESP_OK) return 0;
    uint32_t bestPeer = 0;
    const uint16_t limit = min(count, WIFI_STA_SCAN_RECORD_LIMIT);
    for (uint16_t i = 0; i < limit; i++) {
        wifi_ap_record_t record;
        if (esp_wifi_scan_get_ap_record(&record) != ESP_OK) break;
        const uint32_t peer = wifiStaPeerID(record);
        if (!peer) continue;
        const bool fresh = peer != g_wifiStaFailedPeer;
        const bool bestFresh = bestPeer != g_wifiStaFailedPeer;
        if (!bestPeer || (fresh != bestFresh ? fresh :
            record.rssi > best.rssi || (record.rssi == best.rssi && peer < bestPeer))) {
            best = record;
            bestPeer = peer;
        }
    }
    return bestPeer;
}

static bool wifiStaOverlapsAP() {
    const uint32_t sharedMask = (uint32_t)WiFi.subnetMask() & (uint32_t)WIFI_AP_MASK;
    return ((uint32_t)WiFi.localIP() & sharedMask) == ((uint32_t)WiFi.softAPIP() & sharedMask);
}

static const char* wifiStaStateName() {
    if (!g_wifiStaEnabled.load()) return "off";
    switch (g_wifiStaState) {
        case WifiStaState::Waiting: return "waiting";
        case WifiStaState::Scanning: return "scanning";
        case WifiStaState::Connecting: return "connecting";
        case WifiStaState::Connected: return "connected";
    }
    return "unknown";
}

static void wifiStaTick() {
    if (!g_wifiStaEnabled.load()) return;
    const uint32_t now = nowMs();
    const uint32_t elapsed = now - g_wifiStaSince;
    switch (g_wifiStaState) {
        case WifiStaState::Waiting: {
            if (elapsed < g_wifiStaWaitMs) return;
            if (!g_wifiStaDeferredForClients && WiFi.softAPgetStationNum()) {
                g_wifiStaDeferredForClients = true;
                g_wifiStaSince = now;
                g_wifiStaWaitMs = WIFI_STA_AP_CLIENT_DEFER_MS;
                return;
            }
            if (WiFi.STA.connected()) {
                WiFi.disconnectAsync(false, false);
                wifiStaSchedule(now, WIFI_STA_LINK_LOSS_MS);
                return;
            }
            wifi_scan_config_t config = {};
            config.channel = WIFI_MESH_CHANNEL;
            config.scan_type = WIFI_SCAN_TYPE_PASSIVE;
            config.scan_time.passive = WIFI_STA_PASSIVE_DWELL_MS;
            g_wifiStaScanResult.store(WifiScanResult::Pending);
            const esp_err_t result = esp_wifi_scan_start(&config, false);
            if (result != ESP_OK) {
                g_wifiStaScanResult.store(WifiScanResult::Idle);
                Serial.printf("[WiFi] STA scan start failed (%d)\n", (int)result);
                wifiStaSchedule(now, WIFI_STA_RETRY_MS);
                return;
            }
            g_wifiStaState = WifiStaState::Scanning;
            g_wifiStaSince = now;
            return;
        }
        case WifiStaState::Scanning: {
            const WifiScanResult result = g_wifiStaScanResult.load();
            if (result == WifiScanResult::Pending && elapsed < WIFI_STA_SCAN_TIMEOUT_MS) return;
            if (result == WifiScanResult::Pending) esp_wifi_scan_stop();
            g_wifiStaScanResult.store(WifiScanResult::Idle);
            wifi_ap_record_t best = {};
            const uint32_t peer = result == WifiScanResult::Complete ? wifiStaSelect(best) : 0;
            esp_wifi_clear_ap_list();
            if (result != WifiScanResult::Complete) {
                Serial.println(result == WifiScanResult::Pending ? "[WiFi] STA scan timeout" : "[WiFi] STA scan failed");
            } else if (peer && !WiFi.STA.connected()) {
                const char* ssid = reinterpret_cast<const char*>(best.ssid);
                const char* password = staPasswordFor(peer);
                if (password && WiFi.STA.connect(ssid, password, WIFI_MESH_CHANNEL, best.bssid)) {
                    g_wifiStaPeer = peer;
                    g_wifiStaState = WifiStaState::Connecting;
                    g_wifiStaSince = now;
                    Serial.printf("[WiFi] STA connecting to %s (RSSI %d)\n", ssid, (int)best.rssi);
                    return;
                }
                g_wifiStaFailedPeer = peer;
                Serial.printf("[WiFi] STA connect start failed for %08X\n", (unsigned)peer);
            }
            wifiStaSchedule(now, WIFI_STA_RETRY_MS);
            return;
        }
        case WifiStaState::Connecting:
            if (WiFi.status() == WL_CONNECTED) {
                if (wifiStaOverlapsAP()) {
                    Serial.printf("[WiFi] STA subnet overlaps AP for peer %08X\n", (unsigned)g_wifiStaPeer);
                } else {
                    g_wifiStaState = WifiStaState::Connected;
                    g_wifiStaFailedPeer = 0;
                    g_wifiStaRouteReady.store(true);
                    Serial.printf("[WiFi] STA connected to %08X, IP %s, main stack low-water %u bytes\n",
                                  (unsigned)g_wifiStaPeer, WiFi.localIP().toString().c_str(),
                                  (unsigned)uxTaskGetStackHighWaterMark(nullptr));
                    return;
                }
            } else if (elapsed < WIFI_STA_CONNECT_TIMEOUT_MS) {
                return;
            } else {
                Serial.printf("[WiFi] STA association/DHCP timeout for %08X\n", (unsigned)g_wifiStaPeer);
            }
            g_wifiStaFailedPeer = g_wifiStaPeer;
            WiFi.disconnectAsync(false, false);
            wifiStaSchedule(now, WIFI_STA_RETRY_MS);
            return;
        case WifiStaState::Connected:
            if (WiFi.status() != WL_CONNECTED) {
                Serial.printf("[WiFi] STA link lost to %08X\n", (unsigned)g_wifiStaPeer);
                WiFi.disconnectAsync(false, false);
                wifiStaSchedule(now, WIFI_STA_LINK_LOSS_MS);
            }
            return;
    }
}

// ============================================================================
// 16. TRASPORTO BLE (peripheral + central)
// ============================================================================
class QorlynBleServerCB : public BLEServerCallbacks {
    void onConnect(BLEServer*) override {
        g_bleCentralConnected = true;
        Serial.println("[BLE] central connected");
    }
    void onDisconnect(BLEServer*) override {
        g_bleCentralConnected = false;
        Serial.println("[BLE] central disconnected");
        if (!g_sleepQuiescing.load()) BLEDevice::startAdvertising();
    }
};

static void bleHandleIncoming(const uint8_t* data, size_t len);

class QorlynBleRxCB : public BLECharacteristicCallbacks {
    void onWrite(BLECharacteristic* c) override {
        String v = c->getValue();
        if (v.length() < 1) return;
        bleHandleIncoming((const uint8_t*)v.c_str(), v.length());
    }
};

static bool bleSendPeripheral(const uint8_t* data, size_t len) {
    if (!g_btReady || !g_bleCentralConnected || !g_bleTxChar) return false;
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > BLE_MTU_PAYLOAD) chunk = BLE_MTU_PAYLOAD;
        g_bleTxChar->setValue((uint8_t*)(data + off), chunk);
        g_bleTxChar->notify();
        off += chunk;
        vTaskDelay(pdMS_TO_TICKS(5));
    }
    return true;
}

static void bleCentralNotifyCB(BLERemoteCharacteristic* c, uint8_t* data, size_t len, bool isNotify) {
    (void)c; (void)isNotify;
    bleHandleIncoming(data, len);
}

static void bleCentralScanTask(void*) {
    struct CentralOperation {
        CentralOperation() { g_bleCentralBusy.store(true); }
        ~CentralOperation() { g_bleCentralBusy.store(false); }
    };
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(BLE_SCAN_INTERVAL_MS));
        if (!g_btReady) continue;
        if (!g_bleScanEnabled) continue;
        if (g_sleepQuiescing.load()) continue;
        CentralOperation operation;
        if (g_sleepQuiescing.load()) continue;

        int active = 0;
        for (int i = 0; i < BLE_MAX_CENTRALS; i++) if (g_bleCentrals[i].active) active++;
        if (active >= BLE_MAX_CENTRALS) continue;

        BLEScan* scan = BLEDevice::getScan();
        scan->setActiveScan(true);
        BLEScanResults* res = scan->start(3, false);
        if (!res) continue;

        for (int i = 0; i < res->getCount(); i++) {
            BLEAdvertisedDevice dev = res->getDevice(i);
            if (!dev.haveName()) continue;
            String name = dev.getName().c_str();
            if (!name.startsWith(BLE_DEVICE_PREFIX)) continue;

            int dash = name.lastIndexOf('-');
            if (dash < 0) continue;
            uint32_t peerID = strtoul(name.substring(dash + 1).c_str(), nullptr, 16);
            if (peerID == 0 || peerID == myID) continue;

            // Elezione BLE: l'ID piu' alto si connette come central
            // (basta che solo uno dei due lati tenti la connessione)
            if (peerID > myID) continue;

            bool dup = false;
            for (int j = 0; j < BLE_MAX_CENTRALS; j++)
                if (g_bleCentrals[j].active && g_bleCentrals[j].peerID == peerID) { dup = true; break; }
            if (dup) continue;

            int slot = -1;
            for (int j = 0; j < BLE_MAX_CENTRALS; j++)
                if (!g_bleCentrals[j].active) { slot = j; break; }
            if (slot < 0) break;

            Serial.printf("[BLE] connecting to %s\n", name.c_str());
            BLEClient* cli = BLEDevice::createClient();
            if (!cli->connect(&dev)) {
                Serial.println("[BLE] connect fail");
                delete cli;
                continue;
            }
            BLERemoteService* svc = cli->getService(BLE_SVC_UUID);
            if (!svc) { cli->disconnect(); delete cli; continue; }
            BLERemoteCharacteristic* txr = svc->getCharacteristic(BLE_TX_CHAR_UUID);
            BLERemoteCharacteristic* rxr = svc->getCharacteristic(BLE_RX_CHAR_UUID);
            if (!txr || !rxr) { cli->disconnect(); delete cli; continue; }
            if (txr->canNotify()) txr->registerForNotify(bleCentralNotifyCB);

            g_bleCentrals[slot].active = true;
            g_bleCentrals[slot].client = cli;
            g_bleCentrals[slot].txChar = txr;
            g_bleCentrals[slot].rxChar = rxr;
            g_bleCentrals[slot].peerID = peerID;
            g_bleCentrals[slot].lastSeen = nowMs();
            Serial.printf("[BLE] central linked to %08X\n", peerID);
        }
    }
}

static void bleSetup() {
    snprintf(g_bleName, sizeof(g_bleName), "%s-%08X", BLE_DEVICE_PREFIX, myID);
    if (!BLEDevice::init(g_bleName)) return;
    BLEDevice::setMTU(517);
    g_bleServer = BLEDevice::createServer();
    g_bleServer->setCallbacks(new QorlynBleServerCB());

    BLEService* svc = g_bleServer->createService(BLE_SVC_UUID);

    g_bleRxChar = svc->createCharacteristic(BLE_RX_CHAR_UUID,
        BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR);
    g_bleRxChar->setCallbacks(new QorlynBleRxCB());

    g_bleTxChar = svc->createCharacteristic(BLE_TX_CHAR_UUID,
        BLECharacteristic::PROPERTY_NOTIFY);
    g_bleTxChar->addDescriptor(new BLE2902());

    svc->start();

    BLEAdvertising* adv = BLEDevice::getAdvertising();
    adv->addServiceUUID(BLE_SVC_UUID);
    adv->setScanResponse(true);
    BLEDevice::startAdvertising();

    g_btReady = true;
    Serial.println("[BLE] peripheral ready");

    xTaskCreatePinnedToCore(bleCentralScanTask, "bleScan", 4096, nullptr, 1, &bleTaskHandle, 0);
}

// ============================================================================
// 17. BLE chunking
// ============================================================================
static uint8_t  s_bleRxBuf[sizeof(GPacket) * 2];
static size_t   s_bleRxLen = 0;

static void bleHandleIncoming(const uint8_t* data, size_t len) {
    if (!bleRxQueue || g_sleepQuiescing.load()) return;
    if (len == sizeof(GPacket)) {
        GPacket p;
        memcpy(&p, data, sizeof(GPacket));
        if (p.stx == STX_BYTE && p.etx == ETX_BYTE && p.version == G_VERSION
            && p.senderID != myID) {
            // Non processare qui: queue al mainTask (stack 16 KB)
            xQueueSend(bleRxQueue, &p, 0);
        }
        return;
    }
    if (s_bleRxLen + len <= sizeof(s_bleRxBuf)) {
        memcpy(s_bleRxBuf + s_bleRxLen, data, len);
        s_bleRxLen += len;
        if (s_bleRxLen >= sizeof(GPacket)) {
            GPacket p;
            memcpy(&p, s_bleRxBuf, sizeof(GPacket));
            s_bleRxLen = 0;
            if (p.stx == STX_BYTE && p.etx == ETX_BYTE && p.version == G_VERSION
                && p.senderID != myID) {
                xQueueSend(bleRxQueue, &p, 0);
            }
        }
    } else {
        s_bleRxLen = 0;
    }
}

static bool bleSend(const GPacket& p) {
    if (!g_btReady) return false;
    bool sent = bleSendPeripheral((const uint8_t*)&p, sizeof(GPacket));
    for (int i = 0; i < BLE_MAX_CENTRALS; i++) {
        if (!g_bleCentrals[i].active) continue;
        if (p.targetID != BROADCAST_ID && g_bleCentrals[i].peerID != p.targetID) continue;
        BLERemoteCharacteristic* rxr = g_bleCentrals[i].rxChar;
        if (!rxr) continue;
        size_t off = 0;
        while (off < sizeof(GPacket)) {
            size_t chunk = sizeof(GPacket) - off;
            if (chunk > BLE_MTU_PAYLOAD) chunk = BLE_MTU_PAYLOAD;
            if (!rxr->writeValue((uint8_t*)((const uint8_t*)&p + off), chunk, false)) break;
            off += chunk;
        }
        if (off == sizeof(GPacket)) {
            sent = true;
            g_bleCentrals[i].lastSeen = nowMs();
            if (p.targetID != BROADCAST_ID) break;
        }
    }
    return sent;
}

// ============================================================================
// 18. SELEZIONE TRASPORTO + BRIDGING
// ============================================================================
static bool protoReady(ProtoType p) {
    switch (p) {
        case PROTO_LORA: return g_loraReady;
        case PROTO_WIFI: return g_wifiReady;
        case PROTO_BT:   return g_btReady && (g_bleCentralConnected || g_bleCentrals[0].active || g_bleCentrals[1].active);
    }
    return false;
}

static ProtoType selectProtoFor(uint32_t target) {
    if (target != BROADCAST_ID) {
        PeerSession* ps = peerFind(target);
        if (ps && ps->state != PEER_NONE) {
            ProtoType pref = (ProtoType)ps->lastSeenProto;
            if (protoReady(pref)) return pref;
        }
    }
    if (g_loraReady) return PROTO_LORA;
    if (g_wifiReady) return PROTO_WIFI;
    if (protoReady(PROTO_BT)) return PROTO_BT;
    return PROTO_LORA;
}

static bool sendVia(ProtoType proto, const GPacket& p) {
    switch (proto) {
        case PROTO_LORA: return enqueueTx(p);
        case PROTO_WIFI: return wifiSend(p);
        case PROTO_BT:   return bleSend(p);
    }
    return false;
}

static bool authMessageType(uint8_t type);

static bool transmitFrame(GPacket& p) {
    // Handshake: use every active transport, keeping the signed sender and target IDs.
    // Il dedup sul ricevente scartera' i duplicati.
    if (authMessageType(p.msgType)) {
        bool sent = false;
        for (uint8_t i = 0; i < 3; i++) {
            ProtoType pt = (ProtoType)i;
            if (!protoReady(pt)) continue;
            GPacket copy = p;
            copy.originProto = (uint8_t)pt;
            if (sendVia(pt, copy)) sent = true;
        }
        if (!sent) Serial.println("[TX] handshake: nessun proto ready");
        return sent;
    }
    const ProtoType preferred = selectProtoFor(p.targetID);
    p.originProto = (uint8_t)preferred;
    if (protoReady(preferred) && sendVia(preferred, p)) return true;
    for (uint8_t i = 0; i < 3; i++) {
        const ProtoType candidate = (ProtoType)i;
        if (candidate == preferred || !protoReady(candidate)) continue;
        p.originProto = i;
        if (sendVia(candidate, p)) return true;
    }
    return false;
}

// ============================================================================
// 19. ONION ROUTING (X25519 effimero per-hop)
// ============================================================================
static void onionTrackerSweep() {
    const unsigned long now = nowMs();
    for (auto& tracker : g_onionTrackers) {
        if (!tracker.active || now - tracker.sentAt < ONION_TRACKER_TTL) continue;
        reportDelivery(DeliveryKind::OnionEndToEnd, DeliveryState::TimedOut, tracker.targetID, tracker.token);
        tracker.active = false;
    }
}

static OnionTracker* onionTrackerAlloc() {
    for (auto& tracker : g_onionTrackers) if (!tracker.active) return &tracker;
    return nullptr;
}

static uint32_t nextOnionToken() {
    for (;;) {
        const uint32_t token = esp_random();
        if (!token) continue;
        bool used = false;
        for (const auto& tracker : g_onionTrackers) {
            if (tracker.active && tracker.token == token) { used = true; break; }
        }
        if (!used) return token;
    }
}

static bool onionTrackerConsume(uint32_t token, uint32_t sender) {
    for (auto& tracker : g_onionTrackers) {
        if (!tracker.active || tracker.token != token || tracker.targetID != sender) continue;
        reportDelivery(DeliveryKind::OnionEndToEnd, DeliveryState::Acknowledged, sender, token);
        tracker.active = false;
        return true;
    }
    return false;
}

static ReceiveResult dispatchOnionDelivered(uint32_t origSender, uint8_t type,
                                            uint8_t* data, uint16_t len,
                                            bool ackReq, uint32_t ackToken);

static bool onionBuildLayer(const uint8_t* hop_pk,
                            const uint8_t* plaintext, uint16_t ptLen,
                            uint8_t* out, uint16_t& outLen) {
    if (ptLen + ONION_LAYER_OVERHEAD > ONION_BUF) return false;
    uint8_t eph_sk[X25519_KEY_SIZE];
    uint8_t eph_pk[X25519_KEY_SIZE];
    if (!x25519GenKeypair(eph_sk, eph_pk)) return false;
    uint8_t K[32];
    if (!x25519Shared(eph_sk, hop_pk, K)) return false;

    uint8_t aad[X25519_KEY_SIZE];
    memcpy(aad, eph_pk, X25519_KEY_SIZE);

    uint8_t ct[ONION_BUF];
    uint16_t ctLen = 0;
    if (!x25519Encrypt(K, aad, X25519_KEY_SIZE, plaintext, ptLen, ct, ctLen)) return false;

    memcpy(out, eph_pk, X25519_KEY_SIZE);
    memcpy(out + X25519_KEY_SIZE, ct, ctLen);
    outLen = X25519_KEY_SIZE + ctLen;
    return true;
}

static SendResult onionSend(GMessageType finalType, uint32_t target,
                            const uint8_t* data, uint16_t dataLen,
                            const uint32_t* hops, uint8_t nHops,
                            bool ackReq) {
    if (nHops >= ONION_MAX_HOPS) return SendResult::InvalidTarget;
    const uint8_t pathLen = nHops + 1;

    uint32_t path[ONION_MAX_HOPS];
    for (uint8_t i = 0; i < nHops; i++) path[i] = hops[i];
    path[nHops] = target;

    for (uint8_t i = 0; i < pathLen; i++) {
        if (path[i] == 0 || path[i] == BROADCAST_ID || (i == 0 && path[i] == myID)) return SendResult::InvalidTarget;
        if (path[i] == myID) {
            if (!g_x25519_ready) return SendResult::NoSession;
            continue;
        }
        if (isBlocked(path[i])) return SendResult::Blocked;
        PeerSession* ps = peerFind(path[i]);
        if (!ps || !ps->has_x25519_pk) {
            Serial.printf("[ONION] no x25519 pk for %08X\n", path[i]);
            return SendResult::NoSession;
        }
    }

    uint16_t overhead = ONION_LAYER_OVERHEAD * pathLen + ONION_INNER_HDR;
    if (dataLen + overhead > MAX_MESSAGE_BYTES) return SendResult::TooLong;
    OnionTracker* tracker = ackReq ? onionTrackerAlloc() : nullptr;
    if ((ackReq && !tracker) || !outgoingAlloc()) return SendResult::QueueFull;
    const uint32_t ackToken = tracker ? nextOnionToken() : 0;

    {
        uint16_t i = 0;
        uint16_t innerLen = ONION_INNER_HDR + dataLen;
        uint8_t p0[ONION_BUF];
        p0[i++] = 0; p0[i++] = 0; p0[i++] = 0; p0[i++] = 0;
        p0[i++] = (uint8_t)finalType;
        p0[i++] = ackReq ? ONION_FLAG_ACK_REQ : 0;
        p0[i++] = (innerLen >> 8) & 0xFF;
        p0[i++] = innerLen & 0xFF;
        p0[i++] = (myID >> 24) & 0xFF;
        p0[i++] = (myID >> 16) & 0xFF;
        p0[i++] = (myID >>  8) & 0xFF;
        p0[i++] = (myID      ) & 0xFF;
        p0[i++] = (ackToken >> 24) & 0xFF;
        p0[i++] = (ackToken >> 16) & 0xFF;
        p0[i++] = (ackToken >>  8) & 0xFF;
        p0[i++] = (ackToken      ) & 0xFF;
        if (dataLen) { memcpy(p0 + i, data, dataLen); i += dataLen; }

        const uint8_t* target_pk = target == myID ? g_x25519_pk : peerFind(target)->x25519_pk;
        uint16_t curLen = 0;
        if (!onionBuildLayer(target_pk, p0, i, s_onionA, curLen)) return SendResult::EncryptionFailed;
        uint16_t bufLen = curLen;
        uint8_t* cur = s_onionA;
        uint8_t* nxt = s_onionB;

        for (int k = (int)nHops - 1; k >= 0; k--) {
            const uint8_t* hop_pk = path[k] == myID ? g_x25519_pk : peerFind(path[k])->x25519_pk;
            uint32_t nextHop = path[k + 1];

            uint8_t plain[ONION_BUF];
            uint16_t j = 0;
            plain[j++] = (nextHop >> 24) & 0xFF;
            plain[j++] = (nextHop >> 16) & 0xFF;
            plain[j++] = (nextHop >>  8) & 0xFF;
            plain[j++] = (nextHop      ) & 0xFF;
            plain[j++] = (uint8_t)MSG_ONION;
            plain[j++] = 0;
            plain[j++] = (bufLen >> 8) & 0xFF;
            plain[j++] = bufLen & 0xFF;
            memcpy(plain + j, cur, bufLen); j += bufLen;

            uint16_t outLen = 0;
            if (!onionBuildLayer(hop_pk, plain, j, nxt, outLen)) return SendResult::EncryptionFailed;
            uint8_t* t = cur; cur = nxt; nxt = t;
            bufLen = outLen;
        }

        Serial.printf("[ONION] send path=%u target=%08X len=%u ack=%d\n",
                      pathLen, target, bufLen, ackReq ? 1 : 0);

        const SendResult result = outgoingStart(MSG_ONION, path[0], cur, bufLen, FLAG_RELAY_OK);
        if (result != SendResult::Accepted) return result;
    }
    if (tracker) {
        *tracker = {true, ackToken, target, nowMs()};
        reportDelivery(DeliveryKind::OnionEndToEnd, DeliveryState::Pending, target, ackToken);
    }
    return SendResult::Accepted;
}

static ReceiveResult handleOnionLayer(uint8_t* data, uint16_t len) {
    if (!g_x25519_ready) return ReceiveResult::RetryLater;
    if (len < ONION_EPH_PUB + ENC_OVERHEAD + ONION_LAYER_HDR) return ReceiveResult::Rejected;

    const uint8_t* eph_pub = data;
    const uint8_t* ct = data + ONION_EPH_PUB;
    uint16_t ctLen = len - ONION_EPH_PUB;

    uint8_t K[32];
    if (!x25519Shared(g_x25519_sk, eph_pub, K)) return ReceiveResult::Rejected;

    uint8_t aad[X25519_KEY_SIZE];
    memcpy(aad, eph_pub, X25519_KEY_SIZE);

    uint16_t plainLen = 0;
    if (!x25519Decrypt(K, aad, X25519_KEY_SIZE, ct, ctLen, s_onionPlain, plainLen)) {
        Serial.println("[ONION] decrypt fail");
        return ReceiveResult::Rejected;
    }
    if (plainLen < ONION_LAYER_HDR) return ReceiveResult::Rejected;

    uint32_t nextHop = ((uint32_t)s_onionPlain[0] << 24) | ((uint32_t)s_onionPlain[1] << 16)
                     | ((uint32_t)s_onionPlain[2] <<  8) |  (uint32_t)s_onionPlain[3];
    uint8_t  nextType = s_onionPlain[4];
    uint8_t  nextFlags = s_onionPlain[5];
    uint16_t innerLen = ((uint16_t)s_onionPlain[6] << 8) | s_onionPlain[7];
    uint8_t* inner    = s_onionPlain + ONION_LAYER_HDR;
    if (innerLen != plainLen - ONION_LAYER_HDR) return ReceiveResult::Rejected;

    if (nextHop == 0) {
        if (innerLen < ONION_INNER_HDR || (nextFlags & ~ONION_FLAG_ACK_REQ)) return ReceiveResult::Rejected;
        uint32_t origSender = ((uint32_t)inner[0] << 24) | ((uint32_t)inner[1] << 16)
                            | ((uint32_t)inner[2] <<  8) |  (uint32_t)inner[3];
        uint32_t token = ((uint32_t)inner[4] << 24) | ((uint32_t)inner[5] << 16)
                       | ((uint32_t)inner[6] <<  8) |  (uint32_t)inner[7];
        bool ackReq = (nextFlags & ONION_FLAG_ACK_REQ) != 0;
        uint8_t* userData = inner + ONION_INNER_HDR;
        uint16_t userLen = innerLen - ONION_INNER_HDR;

        if (!origSender || origSender == BROADCAST_ID || (ackReq && !token) || isBlocked(origSender))
            return ReceiveResult::Rejected;
        if (nextType == MSG_ONION || nextType == MSG_ACK || nextType == MSG_ONION_ACK)
            return ReceiveResult::Rejected;

        return dispatchOnionDelivered(origSender, nextType, userData, userLen, ackReq, token);
    }
    if (nextType != MSG_ONION || nextFlags || nextHop == myID || nextHop == BROADCAST_ID ||
        isBlocked(nextHop) || innerLen < ONION_EPH_PUB + ENC_OVERHEAD + ONION_LAYER_HDR)
        return ReceiveResult::Rejected;

    if (outgoingStart(MSG_ONION, nextHop, inner, innerLen, FLAG_RELAY_OK) != SendResult::Accepted)
        return ReceiveResult::RetryLater;
    Serial.printf("[ONION] relay -> %08X (%u B)\n", nextHop, innerLen);
    return ReceiveResult::Accepted;
}

// ============================================================================
// 20. ONION DELIVERY + ACK end-to-end
// ============================================================================
static ReceiveResult dispatchOnionDelivered(uint32_t origSender, uint8_t type,
                                            uint8_t* data, uint16_t len,
                                            bool ackReq, uint32_t ackToken) {
    if (ackReq && origSender != myID) {
        PeerSession* peer = peerFind(origSender);
        if (peer && peer->has_x25519_pk) {
            uint8_t ephSk[X25519_KEY_SIZE];
            uint8_t payload[X25519_KEY_SIZE + ENC_OVERHEAD + ONION_TOKEN_LEN];
            uint8_t key[32];
            if (!x25519GenKeypair(ephSk, payload) || !x25519Shared(ephSk, peer->x25519_pk, key))
                return ReceiveResult::RetryLater;
            const uint8_t token[ONION_TOKEN_LEN] = {
                (uint8_t)(ackToken >> 24), (uint8_t)(ackToken >> 16),
                (uint8_t)(ackToken >> 8), (uint8_t)ackToken
            };
            uint16_t ctLen = 0;
            if (!x25519Encrypt(key, payload, X25519_KEY_SIZE, token, sizeof(token), payload + X25519_KEY_SIZE, ctLen))
                return ReceiveResult::RetryLater;
            if (outgoingStart(MSG_ONION_ACK, origSender, payload, X25519_KEY_SIZE + ctLen,
                              FLAG_RELAY_OK | FLAG_X25519_ENC) != SendResult::Accepted)
                return ReceiveResult::RetryLater;
            Serial.printf("[ONION] ACK queued -> %08X\n", origSender);
        } else {
            Serial.printf("[ONION] no X25519 key for end-to-end ACK to %08X\n", origSender);
        }
    }

    switch (type) {
        case MSG_HEARTBEAT:
            Serial.printf("[ONION] HB from %08X\n", origSender);
            break;
        case MSG_SOS_MEDIC:
            Serial.printf("[ONION] !!! SOS from %08X !!!\n", origSender);
            showSosAlert("SOS (onion)");
            break;
        case MSG_CHAT: {
            char buf[MAX_MESSAGE_BYTES + 1];
            uint16_t n = len > MAX_MESSAGE_BYTES ? MAX_MESSAGE_BYTES : len;
            memcpy(buf, data, n); buf[n] = '\0';
            Serial.printf("[ONION] Chat %08X: %s\n", origSender, buf);
            updateUI("CHAT", buf);
            break;
        }
        default:
            Serial.printf("[ONION] type 0x%02X len=%u from %08X\n", type, len, origSender);
            break;
    }
    if (ackReq && origSender == myID) onionTrackerConsume(ackToken, myID);
    return ReceiveResult::Accepted;
}

static ReceiveResult handleOnionAckPacket(const GPacket& frame, const uint8_t* data, uint16_t len) {
    if (!g_x25519_ready) return ReceiveResult::RetryLater;
    if (frame.targetID != myID || frame.totalFrames != 1 || !(frame.flags & FLAG_X25519_ENC) ||
        len != X25519_KEY_SIZE + ENC_OVERHEAD + ONION_TOKEN_LEN) return ReceiveResult::Rejected;

    uint8_t key[32];
    if (!x25519Shared(g_x25519_sk, data, key)) return ReceiveResult::Rejected;
    uint8_t token[ONION_TOKEN_LEN];
    uint16_t tokenLen = 0;
    if (!x25519Decrypt(key, data, X25519_KEY_SIZE, data + X25519_KEY_SIZE, len - X25519_KEY_SIZE,
                       token, tokenLen) || tokenLen != sizeof(token))
        return ReceiveResult::Rejected;

    const uint32_t id = ((uint32_t)token[0] << 24) | ((uint32_t)token[1] << 16)
                      | ((uint32_t)token[2] << 8) | (uint32_t)token[3];
    if (!onionTrackerConsume(id, frame.senderID)) return ReceiveResult::Rejected;
    updateUI("ONION ACK", "delivered");
    return ReceiveResult::Accepted;
}

// ============================================================================
// 21. AUTHENTICATED KYBER HANDSHAKE
// ============================================================================
static bool authMessageType(uint8_t type) {
    return type >= MSG_AUTH_HELLO && type <= MSG_AUTH_DONE;
}

static bool authQueueMessage(GMessageType role, uint32_t peer, const void* message, uint16_t len) {
    return outgoingStart(role, peer, (const uint8_t*)message, len, FLAG_RELAY_OK) == SendResult::Accepted;
}

static bool authAwaitingApproval(const PendingPeer& pending) {
    return pending.active && (pending.stage == AuthStage::ApproveHello || pending.stage == AuthStage::ApproveOffer);
}

static void authPrintCandidate(const PendingPeer& pending) {
    char fingerprint[2 * AUTH_HASH_SIZE + 1];
    if (!authFingerprint(pending.identity, fingerprint)) return;
    const char* status = authCheckPin(pending.peerID, pending.identity) == AuthPinState::Match
        ? "pinned, approval pending" : "untrusted, compare fingerprint on the peer";
    Serial.printf("[AUTH] %08X %s (%s)\n", (unsigned)pending.peerID, fingerprint, status);
}

static bool authPolicyAccepts(uint32_t peer) {
    switch (g_policy) {
        case POLICY_AUTO: return true;
        case POLICY_WHITELIST: return isWhitelisted(peer);
        case POLICY_HYBRID: return countEstablished() < HYBRID_AUTO_LIMIT;
        default: return false;
    }
}

static bool authCreateConfirmation(AuthConfirmation& confirmation, GMessageType role, const PendingPeer& pending,
                                   const uint8_t* previousHash, const uint8_t* shared) {
    confirmation.version = AUTH_VERSION;
    memcpy(confirmation.initiatorNonce, pending.initiatorNonce, AUTH_NONCE_SIZE);
    memcpy(confirmation.responderNonce, pending.responderNonce, AUTH_NONCE_SIZE);
    memcpy(confirmation.previousHash, previousHash, AUTH_HASH_SIZE);
    return authHmac(role, shared, previousHash, confirmation.proof) &&
           authSign(role, pending.peerID, &confirmation, sizeof(confirmation));
}

static bool authCheckConfirmation(const GPacket& frame, const AuthConfirmation& confirmation,
                                  const PendingPeer& pending, const uint8_t* previousHash) {
    if (confirmation.version != AUTH_VERSION ||
        memcmp(confirmation.initiatorNonce, pending.initiatorNonce, AUTH_NONCE_SIZE) ||
        memcmp(confirmation.responderNonce, pending.responderNonce, AUTH_NONCE_SIZE) ||
        memcmp(confirmation.previousHash, previousHash, AUTH_HASH_SIZE) ||
        authCheckPin(pending.peerID, pending.identity) != AuthPinState::Match ||
        !authVerify(frame, &confirmation, sizeof(confirmation), pending.identity)) return false;

    uint8_t expected[AUTH_HASH_SIZE];
    return authHmac(frame.msgType, pending.shared, previousHash, expected) &&
           mbedtls_ct_memcmp(expected, confirmation.proof, sizeof(expected)) == 0;
}

static bool authSendOffer(PendingPeer& pending) {
    if (!g_authReady || isBlocked(pending.peerID) ||
        authCheckPin(pending.peerID, pending.identity) != AuthPinState::Match || !outgoingAlloc()) return false;

    AuthOffer offer = {};
    offer.version = AUTH_VERSION;
    memcpy(offer.initiatorNonce, pending.initiatorNonce, AUTH_NONCE_SIZE);
    esp_fill_random(offer.responderNonce, AUTH_NONCE_SIZE);
    memcpy(offer.helloHash, pending.helloHash, AUTH_HASH_SIZE);
    memcpy(offer.identity, g_authPublicKey, AUTH_PUB_SIZE);
    memcpy(offer.routeKey, g_x25519_pk, X25519_KEY_SIZE);
    uint8_t shared[AUTH_HASH_SIZE];
    uint8_t digest[AUTH_HASH_SIZE];
    const bool sent = pqc_kyber512_encapsulate(offer.ciphertext, shared, pending.material) == 0 &&
                      authSign(MSG_AUTH_OFFER, pending.peerID, &offer, sizeof(offer)) &&
                      authTranscriptHash(MSG_AUTH_OFFER, myID, pending.peerID, &offer, sizeof(offer), digest) &&
                      authQueueMessage(MSG_AUTH_OFFER, pending.peerID, &offer, sizeof(offer));
    if (sent) {
        memcpy(pending.responderNonce, offer.responderNonce, AUTH_NONCE_SIZE);
        memcpy(pending.offerHash, digest, AUTH_HASH_SIZE);
        memcpy(pending.shared, shared, AUTH_HASH_SIZE);
        pending.stage = AuthStage::OfferSent;
        pending.since = nowMs();
    }
    mbedtls_platform_zeroize(shared, sizeof(shared));
    return sent;
}

static bool authSendFinish(PendingPeer& pending) {
    if (!g_authReady || isBlocked(pending.peerID) ||
        authCheckPin(pending.peerID, pending.identity) != AuthPinState::Match || !outgoingAlloc()) return false;

    AuthConfirmation finish = {};
    uint8_t shared[AUTH_HASH_SIZE];
    uint8_t digest[AUTH_HASH_SIZE];
    const bool sent = pqc_kyber512_decapsulate(shared, pending.material, g_kyber_sk) == 0 &&
                      authCreateConfirmation(finish, MSG_AUTH_FINISH, pending, pending.offerHash, shared) &&
                      authTranscriptHash(MSG_AUTH_FINISH, myID, pending.peerID, &finish, sizeof(finish), digest) &&
                      authQueueMessage(MSG_AUTH_FINISH, pending.peerID, &finish, sizeof(finish));
    if (sent) {
        memcpy(pending.finishHash, digest, AUTH_HASH_SIZE);
        memcpy(pending.shared, shared, AUTH_HASH_SIZE);
        pending.stage = AuthStage::FinishSent;
        pending.since = nowMs();
    }
    mbedtls_platform_zeroize(shared, sizeof(shared));
    return sent;
}

static bool initiateHandshake(uint32_t target) {
    if (!g_authReady || !target || target == BROADCAST_ID || target == myID || isBlocked(target) ||
        pendingFind(target) || !outgoingAlloc()) return false;
    PendingPeer* pending = pendingAlloc();
    if (!pending) return false;

    AuthHello hello = {};
    hello.version = AUTH_VERSION;
    esp_fill_random(hello.nonce, AUTH_NONCE_SIZE);
    memcpy(hello.identity, g_authPublicKey, AUTH_PUB_SIZE);
    memcpy(hello.routeKey, g_x25519_pk, X25519_KEY_SIZE);
    memcpy(hello.kemKey, g_kyber_pk, KYBER_PK_SIZE);
    uint8_t digest[AUTH_HASH_SIZE];
    if (!authSign(MSG_AUTH_HELLO, target, &hello, sizeof(hello)) ||
        !authTranscriptHash(MSG_AUTH_HELLO, myID, target, &hello, sizeof(hello), digest) ||
        !authQueueMessage(MSG_AUTH_HELLO, target, &hello, sizeof(hello))) return false;

    *pending = {};
    pending->active = true;
    pending->stage = AuthStage::HelloSent;
    pending->peerID = target;
    pending->since = nowMs();
    memcpy(pending->initiatorNonce, hello.nonce, AUTH_NONCE_SIZE);
    memcpy(pending->helloHash, digest, AUTH_HASH_SIZE);
    Serial.printf("[AUTH] HELLO to %08X\n", (unsigned)target);
    updateUI("HANDSHAKE", "attesa offerta");
    return true;
}

static ReceiveResult handleAuthHello(const GPacket& frame, const AuthHello& hello) {
    const uint32_t peer = frame.senderID;
    const AuthPinState pin = authCheckPin(peer, hello.identity);
    if (pin == AuthPinState::Changed) {
        Serial.printf("[AUTH] changed identity rejected for %08X\n", (unsigned)peer);
        return ReceiveResult::Rejected;
    }
    if (hello.version != AUTH_VERSION || !authVerify(frame, &hello, sizeof(hello), hello.identity)) return ReceiveResult::Rejected;

    PendingPeer* pending = pendingFind(peer);
    // Simultaneous starts choose the lower ID as initiator. Never replace any other live exchange.
    if (pending && (pending->stage != AuthStage::HelloSent || myID < peer)) {
        if (pending->stage == AuthStage::HelloSent) return ReceiveResult::Accepted;
        uint8_t digest[AUTH_HASH_SIZE];
        const bool knownHello = authTranscriptHash(MSG_AUTH_HELLO, peer, myID, &hello, sizeof(hello), digest) &&
                                memcmp(digest, pending->helloHash, AUTH_HASH_SIZE) == 0;
        return knownHello ? ReceiveResult::Accepted : ReceiveResult::RetryLater;
    }
    if (!pending) pending = pendingAlloc();
    uint8_t digest[AUTH_HASH_SIZE];
    if (!pending) return ReceiveResult::RetryLater;
    if (!authTranscriptHash(MSG_AUTH_HELLO, peer, myID, &hello, sizeof(hello), digest)) return ReceiveResult::Rejected;

    *pending = {};
    pending->active = true;
    pending->peerID = peer;
    pending->stage = AuthStage::ApproveHello;
    pending->since = nowMs();
    memcpy(pending->initiatorNonce, hello.nonce, AUTH_NONCE_SIZE);
    memcpy(pending->helloHash, digest, AUTH_HASH_SIZE);
    memcpy(pending->identity, hello.identity, AUTH_PUB_SIZE);
    memcpy(pending->routeKey, hello.routeKey, X25519_KEY_SIZE);
    memcpy(pending->material, hello.kemKey, KYBER_PK_SIZE);
    if (pin != AuthPinState::Match || !authPolicyAccepts(peer) || !authSendOffer(*pending)) authPrintCandidate(*pending);
    return ReceiveResult::Accepted;
}

static ReceiveResult handleAuthOffer(const GPacket& frame, const AuthOffer& offer) {
    PendingPeer* pending = pendingFind(frame.senderID);
    if (!pending || pending->stage != AuthStage::HelloSent || offer.version != AUTH_VERSION ||
        memcmp(pending->initiatorNonce, offer.initiatorNonce, AUTH_NONCE_SIZE) ||
        memcmp(pending->helloHash, offer.helloHash, AUTH_HASH_SIZE)) return ReceiveResult::Rejected;

    const AuthPinState pin = authCheckPin(frame.senderID, offer.identity);
    if (pin == AuthPinState::Changed) {
        Serial.printf("[AUTH] changed identity rejected for %08X\n", (unsigned)frame.senderID);
        return ReceiveResult::Rejected;
    }
    uint8_t digest[AUTH_HASH_SIZE];
    if (!authVerify(frame, &offer, sizeof(offer), offer.identity) ||
        !authTranscriptHash(MSG_AUTH_OFFER, frame.senderID, myID, &offer, sizeof(offer), digest)) return ReceiveResult::Rejected;

    pending->stage = AuthStage::ApproveOffer;
    pending->since = nowMs();
    memcpy(pending->responderNonce, offer.responderNonce, AUTH_NONCE_SIZE);
    memcpy(pending->offerHash, digest, AUTH_HASH_SIZE);
    memcpy(pending->identity, offer.identity, AUTH_PUB_SIZE);
    memcpy(pending->routeKey, offer.routeKey, X25519_KEY_SIZE);
    memcpy(pending->material, offer.ciphertext, KYBER_CT_SIZE);
    if (pin != AuthPinState::Match || !authSendFinish(*pending)) authPrintCandidate(*pending);
    return ReceiveResult::Accepted;
}

static PeerSession* authSessionSlot(uint32_t peer) {
    if (auto* existing = peerFind(peer)) return existing;
    for (auto& session : peers) if (session.state == PEER_NONE) return &session;
    return nullptr;
}

static void authInstallSession(PeerSession& session, const PendingPeer& pending, const uint8_t* key) {
    session = {};
    session.peerID = pending.peerID;
    session.state = PEER_ESTABLISHED;
    session.tx_seq = 1;
    session.last_activity = peerClockMs();
    session.lastSeenProto = g_lastRxProto;
    memcpy(session.shared_secret, key, AUTH_HASH_SIZE);
    memcpy(session.x25519_pk, pending.routeKey, X25519_KEY_SIZE);
    session.has_x25519_pk = true;
    Serial.printf("[AUTH] ESTABLISHED with %08X\n", (unsigned)pending.peerID);
    updateUI("SECURE", "sessione autenticata");
}

static ReceiveResult handleAuthConfirmation(const GPacket& frame, const AuthConfirmation& confirmation) {
    PendingPeer* pending = pendingFind(frame.senderID);
    const bool finish = frame.msgType == MSG_AUTH_FINISH;
    if (!pending || pending->stage != (finish ? AuthStage::OfferSent : AuthStage::FinishSent) ||
        !authCheckConfirmation(frame, confirmation, *pending, finish ? pending->offerHash : pending->finishHash))
        return ReceiveResult::Rejected;

    PeerSession* slot = authSessionSlot(frame.senderID);
    if (!slot || (finish && !outgoingAlloc())) return ReceiveResult::RetryLater;
    uint8_t key[AUTH_HASH_SIZE];
    // A distinct purpose separates the AES traffic key from the two confirmation proofs.
    bool ready = authHmac(0x80, pending->shared, pending->offerHash, key);
    if (ready && finish) {
        uint8_t digest[AUTH_HASH_SIZE];
        AuthConfirmation done = {};
        ready = authTranscriptHash(MSG_AUTH_FINISH, frame.senderID, myID, &confirmation, sizeof(confirmation), digest) &&
                authCreateConfirmation(done, MSG_AUTH_DONE, *pending, digest, pending->shared) &&
                authQueueMessage(MSG_AUTH_DONE, pending->peerID, &done, sizeof(done));
    }
    if (ready) {
        authInstallSession(*slot, *pending, key);
        pendingFree(frame.senderID);
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    return ready ? ReceiveResult::Accepted : ReceiveResult::RetryLater;
}

static ReceiveResult handleAuthHandshake(const GPacket& frame, const uint8_t* data, uint16_t len) {
    if (!g_authReady || frame.version != G_VERSION || frame.targetID != myID || !frame.senderID ||
        frame.senderID == myID || frame.senderID == BROADCAST_ID || isBlocked(frame.senderID)) return ReceiveResult::Rejected;
    if (frame.msgType == MSG_AUTH_HELLO && len == sizeof(AuthHello)) {
        AuthHello hello;
        memcpy(&hello, data, sizeof(hello));
        return handleAuthHello(frame, hello);
    } else if (frame.msgType == MSG_AUTH_OFFER && len == sizeof(AuthOffer)) {
        AuthOffer offer;
        memcpy(&offer, data, sizeof(offer));
        return handleAuthOffer(frame, offer);
    } else if ((frame.msgType == MSG_AUTH_FINISH || frame.msgType == MSG_AUTH_DONE) && len == sizeof(AuthConfirmation)) {
        AuthConfirmation confirmation;
        memcpy(&confirmation, data, sizeof(confirmation));
        return handleAuthConfirmation(frame, confirmation);
    }
    return ReceiveResult::Rejected;
}

static bool peerAcceptPending(uint32_t peer) {
    PendingPeer* pending = pendingFind(peer);
    if (!pending || !authAwaitingApproval(*pending) || authCheckPin(peer, pending->identity) != AuthPinState::Match)
        return false;
    return pending->stage == AuthStage::ApproveHello ? authSendOffer(*pending) : authSendFinish(*pending);
}

static bool peerTrustPending(uint32_t peer, const char* fingerprint) {
    const PendingPeer* pending = pendingFind(peer);
    if (!g_authReady || !pending || !authAwaitingApproval(*pending) || isBlocked(peer) ||
        authCheckPin(peer, pending->identity) != AuthPinState::Unknown ||
        !authFingerprintMatches(pending->identity, fingerprint)) return false;

    for (auto& pin : g_authStore.pins) {
        if (pin.peerID) continue;
        pin.peerID = peer;
        memcpy(pin.identity, pending->identity, AUTH_PUB_SIZE);
        if (!authCommitStore()) {
            pin = {};
            return false;
        }
        if (!peerAcceptPending(peer)) Serial.println("[AUTH] pin saved; retry approval with a or the Web UI");
        return true;
    }
    Serial.println("[AUTH] pin storage full");
    return false;
}

static bool peerUntrust(uint32_t peer) {
    AuthPin* pin = authPinFor(peer);
    if (!g_authReady || !pin) return false;
    const AuthPin previous = *pin;
    *pin = {};
    if (!authCommitStore()) {
        *pin = previous;
        return false;
    }
    // The persisted pin was removed. Cancel queued retransmissions using its old session.
    for (auto& item : outgoing) {
        if (item.active && item.frames[0].targetID == peer) outgoingFree(&item);
    }
    peerForget(peer);
    return true;
}

static bool peerRejectPending(uint32_t peer) {
    if (!pendingFind(peer)) return false;
    for (auto& item : outgoing) {
        if (item.active && item.frames[0].targetID == peer && authMessageType(item.frames[0].msgType)) outgoingFree(&item);
    }
    pendingFree(peer);
    Serial.printf("[AUTH] local exchange canceled for %08X\n", (unsigned)peer);
    return true;
}

// ============================================================================
// 22. FINAL DISPATCH
// ============================================================================
static ReceiveResult processFinalMessage(GPacket& frame, uint8_t* data, uint16_t len) {
    uint8_t  type   = frame.msgType;
    uint32_t sender = frame.senderID;

    if (isBlocked(sender)) return ReceiveResult::Rejected;

    if (type == MSG_ONION) return handleOnionLayer(data, len);
    if (type == MSG_ONION_ACK) return handleOnionAckPacket(frame, data, len);
    if (authMessageType(type)) return handleAuthHandshake(frame, data, len);
    if (type == MSG_HEARTBEAT) return ReceiveResult::Accepted;  // Presence only; never update routing keys.
    if (type != MSG_CHAT && type != MSG_SOS_MEDIC) return ReceiveResult::Rejected;

    const uint8_t* plain = data;
    uint16_t plainLen = len;
    static uint8_t tmp[MAX_MESSAGE_BYTES];

    if (frame.flags & FLAG_ENCRYPTED) {
        PeerSession* ps = peerFind(sender);
        if (!ps || ps->state != PEER_ESTABLISHED) return ReceiveResult::RetryLater;
        uint16_t outLen = 0;
        if (!decryptGCM_AAD(ps->shared_secret, frame, data, len, tmp, outLen)) return ReceiveResult::Rejected;
        if (frame.seq <= ps->last_rx_seq) return ReceiveResult::Rejected;
        ps->last_rx_seq = frame.seq;
        ps->last_activity = peerClockMs();
        plain = tmp; plainLen = outLen;
    }

    switch (type) {
        case MSG_SOS_MEDIC:
            showSosAlert("SOS MEDICO");
            break;
        case MSG_CHAT: {
            char buf[MAX_MESSAGE_BYTES + 1];
            uint16_t n = plainLen > MAX_MESSAGE_BYTES ? MAX_MESSAGE_BYTES : plainLen;
            memcpy(buf, plain, n); buf[n] = '\0';
            Serial.printf("[RX] Chat %08X: %s\n", sender, buf);
            updateUI("CHAT", buf);
            break;
        }
    }

    // Warning plaintext: loggato solo su seriale, NON sovrascrive l'OLED
    if (!(frame.flags & FLAG_ENCRYPTED) && (frame.flags & FLAG_PLAINTEXT_WARN)
        && frame.targetID != BROADCAST_ID) {
        Serial.printf("[RX] *** PLAINTEXT da %08X ***\n", sender);
    }
    return ReceiveResult::Accepted;
}

// ============================================================================
// 23. RICEZIONE
// ============================================================================
static void handleReceivedPacketFromProto(GPacket& p, ProtoType src) {
    StateLock state;
    if (!state || !validFragment(p) || p.senderID == myID) return;
    g_lastRxProto = (uint8_t)src;

    if (p.targetID != BROADCAST_ID && p.senderID != myID && isBlocked(p.senderID)) return;

    if (!authMessageType(p.msgType) && p.senderID != myID && (ProtoType)p.originProto == src) {
        PeerSession* ps = peerFind(p.senderID);
        if (ps && ps->state != PEER_NONE) ps->lastSeenProto = (uint8_t)src;
    }

    bool isForMe     = (p.targetID == myID);
    bool isBroadcast = (p.targetID == BROADCAST_ID);
    bool forMe       = isForMe || isBroadcast;
    bool relayable   = (p.flags & FLAG_RELAY_OK) && p.ttl > 0 && p.senderID != myID;

    if (!forMe) foreign_packets_count++;

    // Log utile per debug: pacchetti per me (non ACK/HB) da che proto arrivano
    if (forMe && !isBroadcast && p.msgType != MSG_ACK && p.msgType != MSG_HEARTBEAT) {
        Serial.printf("[RX] %s from %08X type=0x%02X frame=%u/%u\n",
                      protoName(src), p.senderID, p.msgType,
                      (unsigned)p.frameIdx + 1, (unsigned)p.totalFrames);
    }

    if (relayable && !isForMe && p.msgType != MSG_ONION && !relaySeenRecently(p)) {
        GPacket r = p;
        r.ttl--;
        ProtoType outProto = src;
        if (p.targetID != BROADCAST_ID) {
            ProtoType preferred = selectProtoFor(p.targetID);
            if (preferred != src && protoReady(preferred)) {
                outProto = preferred;
                Serial.printf("[RELAY] bridge %s -> %s for %08X\n",
                              protoName(src), protoName(outProto), p.targetID);
            }
        }
        r.originProto = (uint8_t)outProto;
        sendVia(outProto, r);
    }
    if (forMe) {
        if (p.msgType == MSG_ACK) outgoingHandleAck(p, p.payload, p.payloadLen);
        else if (p.msgType == MSG_HEARTBEAT && p.totalFrames == 1 && !(p.flags & FLAG_ACK_REQ))
            processFinalMessage(p, p.payload, p.payloadLen);
        else handlePacketReassembly(p);
    }
    lastActivity = nowMs();
}

// ============================================================================
// 24. USER MESSAGE SEND POLICY
// ============================================================================
static SendResult sendUserMessage(SendMode mode, GMessageType type, uint32_t target,
                                  const uint8_t* data, size_t len) {
    StateLock state;
    if (!state) return SendResult::Unavailable;
    lastActivity = nowMs();

    const bool broadcast = mode == SendMode::Broadcast;
    if (broadcast ? target != BROADCAST_ID : target == 0 || target == BROADCAST_ID || target == myID)
        return SendResult::InvalidTarget;
    if (!broadcast && isBlocked(target)) return SendResult::Blocked;

    if (mode == SendMode::Encrypted) {
        if (len > FRAME_PAYLOAD - ENC_OVERHEAD) return SendResult::TooLong;
        PeerSession* peer = peerFind(target);
        if (!peer || peer->state != PEER_ESTABLISHED) return SendResult::NoSession;

        const uint8_t flags = FLAG_RELAY_OK | FLAG_ENCRYPTED | FLAG_ACK_REQ;
        const uint16_t sessionID = g_sessionCounter + 1;
        GPacket p;
        buildHeader(p, type, target, 1, 0, len + ENC_OVERHEAD, flags,
                    sessionID, peer->tx_seq, DEFAULT_TTL);
        uint16_t encryptedLen = 0;
        if (!encryptGCM_AAD(peer->shared_secret, p, data, len, p.payload, encryptedLen))
            return SendResult::EncryptionFailed;
        p.payloadLen = encryptedLen;
        const SendResult result = outgoingStartPacket(p);
        if (result != SendResult::Accepted) return result;
        ++g_sessionCounter;
        ++peer->tx_seq;
        return SendResult::Accepted;
    }

    if (mode != SendMode::EmergencyPlaintext && !broadcast) return SendResult::InvalidTarget;
    if (len > MAX_MESSAGE_BYTES) return SendResult::TooLong;
    const uint8_t flags = FLAG_RELAY_OK | (broadcast ? FLAG_BROADCAST : FLAG_PLAINTEXT_WARN);
    const SendResult result = outgoingStart(type, target, data, len, flags);
    if (result != SendResult::Accepted) return result;
    if (!broadcast) {
        g_plaintextWarnUntil = nowMs() + 3000;
        Serial.printf("[TX] *** PLAINTEXT a %08X ***\n", target);
    }
    return SendResult::Accepted;
}

static const char* sendResultText(SendResult result) {
    switch (result) {
        case SendResult::Accepted: return "Messaggio in coda";
        case SendResult::InvalidTarget: return "Target non valido";
        case SendResult::Blocked: return "Target bloccato";
        case SendResult::NoSession: return "Nessuna sessione stabilita. Avvia HANDSHAKE.";
        case SendResult::TooLong: return "Messaggio troppo lungo per la modalita selezionata";
        case SendResult::EncryptionFailed: return "Cifratura fallita";
        case SendResult::QueueFull: return "Coda di invio piena";
        case SendResult::Unavailable: return "Trasporto non disponibile";
    }
    return "Errore di invio";
}

constexpr size_t DELIVERY_HISTORY_SIZE = 12;
static DeliveryEvent deliveryHistory[DELIVERY_HISTORY_SIZE];
static size_t deliveryHistoryNext = 0;
static size_t deliveryHistoryCount = 0;

static const char* deliveryKindText(DeliveryKind kind) {
    switch (kind) {
        case DeliveryKind::Direct: return "Diretto";
        case DeliveryKind::Broadcast: return "Broadcast";
        case DeliveryKind::OnionHop: return "Onion (hop)";
        case DeliveryKind::OnionEndToEnd: return "Onion (end-to-end)";
    }
    return "Messaggio";
}

static const char* deliveryStateText(DeliveryState state) {
    switch (state) {
        case DeliveryState::Pending: return "in coda";
        case DeliveryState::SentToTransport: return "inoltrato al trasporto";
        case DeliveryState::Acknowledged: return "ACK ricevuto";
        case DeliveryState::TimedOut: return "scaduto senza ACK";
        case DeliveryState::TransportFailed: return "invio al trasporto fallito";
    }
    return "stato sconosciuto";
}

static void formatDeliveryEvent(const DeliveryEvent& event, char* text, size_t size) {
    snprintf(text, size, "%s %08lX -> %08lX: %s", deliveryKindText(event.kind),
             (unsigned long)event.id, (unsigned long)event.target, deliveryStateText(event.state));
}

// Called from the send/receive paths while the shared state lock is held.
static void reportDelivery(DeliveryKind kind, DeliveryState state, uint32_t target, uint32_t id) {
    const DeliveryEvent event{kind, state, target, id};
    deliveryHistory[deliveryHistoryNext] = event;
    deliveryHistoryNext = (deliveryHistoryNext + 1) % DELIVERY_HISTORY_SIZE;
    if (deliveryHistoryCount < DELIVERY_HISTORY_SIZE) ++deliveryHistoryCount;

    char text[110];
    formatDeliveryEvent(event, text, sizeof(text));
    Serial.printf("[DELIVERY] %s\n", text);
}

static String deliveryHistoryText() {
    if (!deliveryHistoryCount) return "Nessun invio da mostrare.";
    String history;
    for (size_t i = 0; i < deliveryHistoryCount; ++i) {
        const size_t index = (deliveryHistoryNext + DELIVERY_HISTORY_SIZE - 1 - i) % DELIVERY_HISTORY_SIZE;
        char text[110];
        formatDeliveryEvent(deliveryHistory[index], text, sizeof(text));
        history += text;
        history += '\n';
    }
    return history;
}

static bool parseHex32(const char* s, uint32_t* out) {
    if (!s) return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    const size_t len = strlen(s);
    if (len == 0 || len > 8 || strspn(s, "0123456789abcdefABCDEF") != len) return false;
    *out = strtoul(s, nullptr, 16);
    return true;
}

// ============================================================================
// 25. HEARTBEAT (include x25519_pk)
// ============================================================================
static unsigned long lastHeartbeat = 0;
static void heartbeatTick() {
    if (nowMs() - lastHeartbeat < HEARTBEAT_INTERVAL_MS) return;
    lastHeartbeat = nowMs();
    outgoingStart(MSG_HEARTBEAT, BROADCAST_ID, nullptr, 0, FLAG_RELAY_OK);

    GPacket hb;
    buildHeader(hb, MSG_HEARTBEAT, BROADCAST_ID, 1, 0, 0,
                FLAG_RELAY_OK | FLAG_BROADCAST,
                ++g_sessionCounter, g_sessionCounter++, DEFAULT_TTL);
    if (g_wifiReady) { hb.originProto = PROTO_WIFI; wifiSend(hb); }
    if (protoReady(PROTO_BT)) { hb.originProto = PROTO_BT; bleSend(hb); }
}

// ============================================================================
// 26. WEB UI
// ============================================================================
static bool webAuth(AsyncWebServerRequest* r) {
    if (!credentialsReady()) {
        r->send(503, "text/plain", "Credenziali non disponibili");
        return false;
    }
    if (!r->authenticate(webUsername(), webPassword())) { r->requestAuthentication(); return false; }
    return true;
}

static bool webWriteAuth(AsyncWebServerRequest* r) {
    if (!webAuth(r)) return false;
    const auto* token = r->getParam("csrf", true);
    if (!token || token->value() != webCsrfToken()) {
        r->send(403, "text/plain", "Token di conferma non valido. Ricarica la pagina.");
        return false;
    }
    return true;
}

static uint8_t parseHops(const String& s, uint32_t* out, uint8_t maxN) {
    uint8_t n = 0; int start = 0;
    while (start < (int)s.length() && n < maxN) {
        int comma = s.indexOf(',', start);
        String tok = (comma < 0) ? s.substring(start) : s.substring(start, comma);
        tok.trim();
        if (tok.length() > 0) {
            char* endp = nullptr;
            uint32_t id = strtoul(tok.c_str(), &endp, 16);
            if (endp && *endp == '\0') out[n++] = id;
        }
        if (comma < 0) break;
        start = comma + 1;
    }
    return n;
}

static String pageMain() {
    String h;
    h += "<!DOCTYPE HTML><html><head><meta charset='utf-8'>";
    h += "<meta name='viewport' content='width=device-width, initial-scale=1'>";
    h += "<title>Qorlyn</title><style>";
    h += "body{font-family:sans-serif;background:#181818;color:#eee;text-align:center;padding:12px;margin:0}";
    h += "button{padding:10px 14px;margin:4px;border:none;border-radius:6px;font-size:14px;cursor:pointer}";
    h += ".sos{background:#d32f2f;color:#fff}.msg{background:#388e3c;color:#fff}";
    h += ".key{background:#fbc02d;color:#000}.onion{background:#5e35b1;color:#fff}";
    h += ".ok{background:#2e7d32;color:#fff}.warn{background:#ef6c00;color:#fff}.danger{background:#c62828;color:#fff}";
    h += "input[type=text]{padding:10px;width:85%;margin:6px;border-radius:6px;border:none;max-width:520px}";
    h += ".hint{font-size:12px;color:#888;margin-top:4px}";
    h += ".card{background:#222;border-radius:8px;padding:12px;margin:12px auto;max-width:640px;text-align:left}";
    h += ".row{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #333;padding:8px 0;gap:8px;flex-wrap:wrap}";
    h += ".mono{font-family:ui-monospace,monospace;font-size:13px}";
    h += "</style></head><body>";

    char idbuf[16]; sprintf(idbuf, "%08X", myID);
    h += "<h2>Qorlyn</h2><div class='mono'>ID: "; h += idbuf; h += "</div>";
    h += "<div class='hint'>LoRa:"; h += g_loraReady ? "ON" : "off";
    h += " | WiFi:"; h += g_wifiReady.load() ? (g_wifiStaRouteReady.load() ? "STA+AP" : "AP") : "off";
    h += " | BLE:";  h += (g_btReady && g_bleCentralConnected) ? "conn" : (g_btReady ? "adv" : "off");
    h += " | Policy: "; h += policyName(g_policy); h += "</div>";
    char identityFingerprint[2 * AUTH_HASH_SIZE + 1];
    h += "<div class='card'>Fingerprint SHA-256 locale <div class='mono' style='overflow-wrap:anywhere'>";
    h += g_authReady && authFingerprint(g_authPublicKey, identityFingerprint) ? identityFingerprint : "non disponibile";
    h += "</div></div>";

    h += "<div class='card'><h3>PENDING</h3>";
    bool any = false;
    for (const auto& pending : g_pending) {
        if (!pending.active) continue;
        any = true;
        char b[16]; snprintf(b, sizeof(b), "%08X", (unsigned)pending.peerID);
        h += "<div class='row'><div class='mono' style='overflow-wrap:anywhere'>"; h += b;
        const bool approval = authAwaitingApproval(pending);
        const bool pinned = approval && authCheckPin(pending.peerID, pending.identity) == AuthPinState::Match;
        if (approval) {
            char fingerprint[2 * AUTH_HASH_SIZE + 1];
            h += "<br>"; h += authFingerprint(pending.identity, fingerprint) ? fingerprint : "non disponibile";
            h += pinned ? "<br>Identita registrata" : "<br>Confronta il fingerprint sul peer e usa TRUST via seriale";
        } else {
            h += " attesa handshake";
        }
        h += "</div><span>";
        if (pinned) {
            h += "<button class='ok' onclick=\"a('/approve?id="; h += b; h += "')\">accetta</button>";
        }
        h += "<button class='warn' onclick=\"a('/reject?id="; h += b; h += "')\">annulla</button>";
        h += "<button class='danger' onclick=\"a('/block?id="; h += b; h += "')\">blocca</button>";
        h += "</span></div>";
    }
    if (!any) h += "<div class='hint'>nessuna</div>";
    h += "</div>";

    h += "<div class='card'><h3>ESTABLISHED</h3>";
    any = false;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peers[i].state != PEER_ESTABLISHED) continue;
        any = true;
        char b[16]; sprintf(b, "%08X", peers[i].peerID);
        h += "<div class='row'><span class='mono'>"; h += b;
        h += " ("; h += protoName(peers[i].lastSeenProto); h += ")";
        h += peers[i].has_x25519_pk ? " x25519:ok" : " x25519:no";
        h += "</span><span>";
        h += "<button class='warn' onclick=\"a('/forget?id="; h += b; h += "')\">dimentica</button>";
        h += "<button class='danger' onclick=\"a('/block?id="; h += b; h += "')\">blocca</button>";
        h += "</span></div>";
    }
    if (!any) h += "<div class='hint'>nessuna</div>";
    h += "</div>";

    h += "<div class='card'><h3>BLOCKED</h3>";
    for (uint8_t i = 0; i < g_blocklist_count; i++) {
        char b[16]; sprintf(b, "%08X", g_blocklist[i]);
        h += "<div class='row'><span class='mono'>"; h += b;
        h += "</span><button class='ok' onclick=\"a('/unblock?id="; h += b; h += "')\">sblocca</button></div>";
    }
    if (!g_blocklist_count) h += "<div class='hint'>nessuno</div>";
    h += "</div>";

    h += "<div class='card'><h3>POLICY</h3>";
    const char* pols[] = {"auto","manual","whitelist","hybrid"};
    for (int i = 0; i < 4; i++) {
        h += "<button class='key' onclick=\"a('/policy?p="; h += String(i); h += "')\">";
        h += pols[i]; if (g_policy == (uint8_t)i) h += " *";
        h += "</button>";
    }
    h += "</div>";

    h += "<div class='card'><h3>WHITELIST</h3>";
    for (uint8_t i = 0; i < g_whitelist_count; i++) {
        char b[16]; sprintf(b, "%08X", g_whitelist[i]);
        h += "<div class='row'><span class='mono'>"; h += b;
        h += "</span><button class='danger' onclick=\"a('/wl_del?id="; h += b; h += "')\">rimuovi</button></div>";
    }
    h += "<div class='row'><input type='text' id='wlid' placeholder='ID hex' style='width:auto;flex:1'>";
    h += "<button class='msg' onclick=\"wl()\">aggiungi</button></div></div>";

    h += "<div class='card'><h3>INVIA</h3>";
    h += "<input type='text' id='t' placeholder='ID destinatario (hex)'>";
    h += "<input type='text' id='hops' placeholder='Onion hops (hex comma sep.)' value=''>";
    h += "<input type='text' id='m' placeholder='Messaggio'>";
    h += "<label><input type='checkbox' id='ack' checked> ACK end-to-end</label>";
    h += "<br><button class='key' onclick=\"s('KEY')\">HANDSHAKE</button>";
    h += "<button class='msg' onclick=\"s('CHAT')\">CHAT CIFRATA</button>";
    h += "<button class='sos' onclick=\"s('SOS')\">SOS CIFRATO</button>";
    h += "<button class='onion' onclick=\"s('ONION')\">ONION</button>";
    h += "<br><button class='msg' onclick=\"s('BROADCAST_CHAT')\">CHAT BROADCAST</button>";
    h += "<button class='sos' onclick=\"s('BROADCAST_SOS')\">SOS BROADCAST</button>";
    h += "<br><button class='danger' onclick=\"s('EMERGENCY_PLAINTEXT_CHAT')\">CHAT IN CHIARO (EMERGENZA)</button>";
    h += "<button class='danger' onclick=\"s('EMERGENCY_PLAINTEXT_SOS')\">SOS IN CHIARO (EMERGENZA)</button>";
    h += "<p id='send-result' role='status'></p>";
    h += "<h3>Stato consegna</h3><pre id='delivery-history' style='white-space:pre-wrap'></pre>";
    h += "</div>";

    h += "<script>";
    h += "var csrf='"; h += webCsrfToken(); h += "';";
    h += "function postForm(path,body){body.set('csrf',csrf);return fetch(path,{method:'POST',body:body});}";
    h += "function a(u){var url=new URL(u,location.href);";
    h += "postForm(url.pathname,url.searchParams).then(r=>r.ok?location.reload():r.text().then(t=>alert(t)));}";
    h += "function wl(){var v=document.getElementById('wlid').value;if(v)a('/wl_add?id='+encodeURIComponent(v));}";
    h += "function refreshDelivery(){var el=document.getElementById('delivery-history');";
    h += "fetch('/delivery',{cache:'no-store'}).then(r=>{if(!r.ok)throw Error();return r.text();})";
    h += ".then(text=>{el.textContent=text;}).catch(()=>{el.textContent='Stato consegna non disponibile.';});}";
    h += "refreshDelivery();setInterval(refreshDelivery,2500);";
    h += "function s(t){";
    h += "var tg=document.getElementById('t').value.trim(),hp=document.getElementById('hops').value,";
    h += "msg=document.getElementById('m').value,ack=document.getElementById('ack').checked?'1':'0';";
    h += "var emergency=t.startsWith('EMERGENCY_PLAINTEXT_');";
    h += "if(!t.startsWith('BROADCAST_')&&!tg){alert('Inserisci un ID destinatario.');return;}";
    h += "if(emergency&&!confirm('Inviare in chiaro al destinatario '+tg+'? Chi intercetta il traffico puo leggerlo.'))return;";
    h += "postForm('/send',new URLSearchParams({type:t,target:tg,";
    h += "hops:hp,ack:ack,msg:msg,confirm:emergency?'1':'0'}))";
    h += ".then(r=>r.text()).then(text=>{document.getElementById('send-result').textContent=text;refreshDelivery();})";
    h += ".catch(()=>{document.getElementById('send-result').textContent='Richiesta di invio non riuscita.';});}";
    h += "</script></body></html>";
    return h;
}

static int sendHttpStatus(SendResult result) {
    switch (result) {
        case SendResult::Accepted: return 202;
        case SendResult::InvalidTarget:
        case SendResult::Blocked: return 400;
        case SendResult::NoSession: return 409;
        case SendResult::TooLong: return 413;
        case SendResult::QueueFull: return 429;
        case SendResult::EncryptionFailed: return 500;
        case SendResult::Unavailable: return 503;
    }
    return 500;
}

static bool webStateAvailable(AsyncWebServerRequest* req, const StateLock& state) {
    if (state && !g_sleepQuiescing.load()) return true;
    req->send(503, "text/plain", "Stato non disponibile durante la sospensione");
    return false;
}

static void setupWeb() {
    if (!credentialsReady()) return;
    server.on("/delivery", HTTP_GET, [](AsyncWebServerRequest* req) {
        if (!webAuth(req)) return;
        String history;
        {
            StateLock state;
            if (!webStateAvailable(req, state)) return;
            history = deliveryHistoryText();
        }
        req->send(200, "text/plain; charset=utf-8", history);
    });
    server.on("/", HTTP_GET, [](AsyncWebServerRequest* req) {
        if (!webAuth(req)) return;
        String page;
        {
            StateLock state;
            if (!webStateAvailable(req, state)) return;
            lastActivity = nowMs();
            page = pageMain();
        }
        auto* response = req->beginResponse(200, "text/html; charset=utf-8", page);
        response->addHeader("Cache-Control", "no-store");
        response->addHeader("X-Frame-Options", "DENY");
        req->send(response);
    });
    server.on("/approve", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("id", true)) { req->send(400,"text/plain","no id"); return; }
        uint32_t id = strtoul(req->getParam("id", true)->value().c_str(), nullptr, 16);
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        bool ok = peerAcceptPending(id);
        req->send(ok?200:400, "text/plain", ok?"ok":"no");
    });
    server.on("/reject", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("id", true)) { req->send(400,"text/plain","no id"); return; }
        uint32_t id = strtoul(req->getParam("id", true)->value().c_str(), nullptr, 16);
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        bool ok = peerRejectPending(id);
        req->send(ok?200:400, "text/plain", ok?"ok":"no");
    });
    server.on("/forget", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("id", true)) { req->send(400,"text/plain","no id"); return; }
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        peerForget(strtoul(req->getParam("id", true)->value().c_str(), nullptr, 16));
        req->send(200, "text/plain", "ok");
    });
    server.on("/block", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("id", true)) { req->send(400,"text/plain","no id"); return; }
        uint32_t id = strtoul(req->getParam("id", true)->value().c_str(), nullptr, 16);
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        peerForget(id); addBlocklist(id); removeWhitelist(id);
        req->send(200, "text/plain", "ok");
    });
    server.on("/unblock", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("id", true)) { req->send(400,"text/plain","no id"); return; }
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        removeBlocklist(strtoul(req->getParam("id", true)->value().c_str(), nullptr, 16));
        req->send(200, "text/plain", "ok");
    });
    server.on("/policy", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("p", true)) { req->send(400,"text/plain","no p"); return; }
        const auto& value = req->getParam("p", true)->value();
        if (value.length() != 1 || value[0] < '0' || value[0] > '3') { req->send(400,"text/plain","bad"); return; }
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        g_policy = value[0] - '0';
        req->send(200, "text/plain", "ok");
    });
    server.on("/wl_add", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("id", true)) { req->send(400,"text/plain","no id"); return; }
        uint32_t id = strtoul(req->getParam("id", true)->value().c_str(), nullptr, 16);
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        if (isBlocked(id)) { req->send(400,"text/plain","blocked"); return; }
        addWhitelist(id);
        req->send(200, "text/plain", "ok");
    });
    server.on("/wl_del", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        if (!req->hasParam("id", true)) { req->send(400,"text/plain","no id"); return; }
        StateLock state;
        if (!webStateAvailable(req, state)) return;
        removeWhitelist(strtoul(req->getParam("id", true)->value().c_str(), nullptr, 16));
        req->send(200, "text/plain", "ok");
    });
    server.on("/send", HTTP_POST, [](AsyncWebServerRequest* req) {
        if (!webWriteAuth(req)) return;
        StateLock requestState;
        if (!webStateAvailable(req, requestState)) return;
        const auto* typeParam = req->getParam("type", true);
        if (!typeParam) { req->send(400, "text/plain", "Tipo di invio mancante"); return; }
        const String& type = typeParam->value();
        const bool broadcast = type == "BROADCAST_CHAT" || type == "BROADCAST_SOS";
        const bool emergency = type == "EMERGENCY_PLAINTEXT_CHAT" || type == "EMERGENCY_PLAINTEXT_SOS";
        const bool sos = type == "SOS" || type == "BROADCAST_SOS" || type == "EMERGENCY_PLAINTEXT_SOS";
        const auto* targetParam = req->getParam("target", true);
        uint32_t target = BROADCAST_ID;
        if (!broadcast && (!targetParam || !parseHex32(targetParam->value().c_str(), &target))) {
            req->send(400, "text/plain", sendResultText(SendResult::InvalidTarget)); return;
        }

        const auto* msgParam = req->getParam("msg", true);
        const String msg = msgParam ? msgParam->value() : "";
        if (type == "KEY" || type == "ONION") {
            StateLock state;
            if (!webStateAvailable(req, state)) return;
            lastActivity = nowMs();
            if (isBlocked(target)) { req->send(400, "text/plain", sendResultText(SendResult::Blocked)); return; }
            if (type == "KEY") {
                bool ok = initiateHandshake(target);
                req->send(ok ? 200 : 400, "text/plain", ok ? "ok" : "fail");
                return;
            }
            const auto* hopsParam = req->getParam("hops", true);
            const auto* ackParam = req->getParam("ack", true);
            uint32_t hops[ONION_MAX_HOPS - 1];
            uint8_t nHops = hopsParam ? parseHops(hopsParam->value(), hops, ONION_MAX_HOPS - 1) : 0;
            if (msg.length() > MAX_MESSAGE_BYTES) { req->send(413, "text/plain", "msg long"); return; }
            const SendResult result = onionSend(MSG_CHAT, target, (const uint8_t*)msg.c_str(), msg.length(),
                                                hops, nHops, ackParam && ackParam->value() == "1");
            req->send(sendHttpStatus(result), "text/plain", sendResultText(result));
            return;
        }
        if (!broadcast && !emergency && type != "CHAT" && type != "SOS") {
            req->send(400, "text/plain", "Tipo di invio non valido"); return;
        }
        if (emergency) {
            const auto* confirmParam = req->getParam("confirm", true);
            if (!confirmParam || confirmParam->value() != "1") {
                req->send(400, "text/plain", "Conferma richiesta per inviare in chiaro"); return;
            }
        }
        const SendMode mode = broadcast ? SendMode::Broadcast
                                        : emergency ? SendMode::EmergencyPlaintext : SendMode::Encrypted;
        const SendResult result = sendUserMessage(mode, sos ? MSG_SOS_MEDIC : MSG_CHAT, target,
                                                  (const uint8_t*)msg.c_str(), sos ? 0 : msg.length());
        req->send(sendHttpStatus(result), "text/plain", sendResultText(result));
    });
    server.begin();
}

// ============================================================================
// 27. SERIAL
// ============================================================================
static char   s_cmdBuf[192];
static size_t s_cmdLen = 0;
static bool s_cmdTooLong = false;

static void serialSendDirect(SendMode mode, GMessageType type, const char* args, const char* usage) {
    const size_t idLen = strcspn(args, " \t");
    char idText[11];  // Optional 0x prefix, eight hexadecimal digits, terminator.
    if (idLen >= sizeof(idText) || (type == MSG_CHAT && !args[idLen])) {
        Serial.println(usage);
        return;
    }
    memcpy(idText, args, idLen);
    idText[idLen] = '\0';
    uint32_t target;
    if (!parseHex32(idText, &target)) { Serial.println(usage); return; }

    const char* msg = type == MSG_CHAT ? args + idLen + 1 : args + idLen;
    if (type == MSG_SOS_MEDIC && msg[strspn(msg, " \t")]) { Serial.println(usage); return; }
    const size_t len = type == MSG_CHAT ? strlen(msg) : 0;
    const SendResult result = sendUserMessage(mode, type, target, (const uint8_t*)msg, len);
    Serial.printf("[TX] %s\n", sendResultText(result));
}

static void serialHelp() {
    Serial.println(F("--- Qorlyn serial commands ---"));
    Serial.println(F("H <id>            handshake autenticato verso id"));
    Serial.println(F("IDENTITY          fingerprint SHA-256 locale"));
    Serial.println(F("TRUST <id> <fingerprint>  registra chiave verificata fuori banda"));
    Serial.println(F("UNTRUST <id>      elimina il pin e la sessione"));
    Serial.println(F("a / r             approva chiave gia registrata / annulla primo pending"));
    Serial.println(F("A                 lista fingerprint in attesa"));
    Serial.println(F("C <id> <msg>      chat cifrata (sessione stabilita richiesta)"));
    Serial.println(F("S <id>            SOS medico cifrato"));
    Serial.println(F("EMERGENCY-PLAINTEXT CHAT <id> <msg>  chat in chiaro"));
    Serial.println(F("EMERGENCY-PLAINTEXT SOS <id>         SOS medico in chiaro"));
    Serial.println(F("B <msg>           broadcast chat"));
    Serial.println(F("O <id> <h1,h2|-> <msg>  onion"));
    Serial.println(F("M                 toggle policy"));
    Serial.println(F("p                 lista peer"));
    Serial.println(F("P                 mostra policy"));
    Serial.println(F("W                 stato trasporti"));
    Serial.println(F("i                 info interferenza"));
    Serial.println(F("F <id>            forget peer"));
    Serial.println(F("X <id>            block peer"));
    Serial.println(F("Z                 azzera peers e pending"));
    Serial.println(F("Y                 toggle BLE central scan"));
    Serial.println(F("R                 re-init radio LoRa"));
    Serial.println(F("h                 hello broadcast"));
    Serial.println(F("k / x             kyber / x25519 keypair"));
    Serial.println(F("CREDENTIALS       mostra credenziali locali attive"));
    Serial.println(F("ROTATE-CREDENTIALS  rigenera la coppia AP/Web al prossimo avvio"));
    Serial.println(F("RESET-CREDENTIALS   rigenera la coppia e cancella password STA al prossimo avvio"));
    Serial.println(F("STA-TRUST <id> <password AP>  registra credenziali peer via seriale"));
    Serial.println(F("STA-FORGET <id>     rimuove credenziali STA al prossimo avvio"));
    Serial.println(F("?                 mostra questo aiuto"));
}

static bool credentialPeerID(const char* text, size_t len, uint32_t& peer) {
    if (!len || len > 8 || strspn(text, "0123456789abcdefABCDEF") != len) return false;
    peer = strtoul(text, nullptr, 16);
    return true;
}

static bool credentialsSerialCommand(const char* line) {
    if (strcmp(line, "CREDENTIALS") == 0) {
        if (credentialsReady()) {
            Serial.printf("[ACCESS] SSID %s%08X\n", WIFI_SSID_PREFIX, (unsigned)myID);
            Serial.printf("[ACCESS] AP password %s\n", g_accessActive.apPassword);
            Serial.printf("[ACCESS] Web login %s, password %s\n", webUsername(), webPassword());
        } else {
            Serial.println(F("[ACCESS] No active credentials. Use RESET-CREDENTIALS for local recovery."));
        }
        if (g_accessChangesPending) Serial.println(F("[ACCESS] Saved changes take effect after reboot."));
        return true;
    }
    const bool reset = strcmp(line, "RESET-CREDENTIALS") == 0;
    if (reset || strcmp(line, "ROTATE-CREDENTIALS") == 0) {
        if (!credentialsRotate(reset)) Serial.println(F("[ACCESS] Credential change failed; active access unchanged."));
        else if (reset) Serial.println(F("[ACCESS] New AP and Web credentials saved, STA peer passwords removed. Reboot to apply."));
        else Serial.println(F("[ACCESS] New AP and Web credentials saved. Reboot to apply."));
        return true;
    }
    if (strncmp(line, "STA-TRUST ", 10) == 0) {
        const char* id = line + 10;
        id += strspn(id, " \t");
        const size_t len = strcspn(id, " \t");
        uint32_t peer;
        if (id[len] && credentialPeerID(id, len, peer) && credentialsSetSta(peer, id + len + 1)) {
            Serial.println(F("[ACCESS] STA peer saved. Reboot to apply."));
        } else {
            Serial.println(F("[ACCESS] STA enrollment failed. Use a lower eligible ID and an 8-63 character WPA passphrase."));
        }
        return true;
    }
    if (strncmp(line, "STA-FORGET ", 11) == 0) {
        const char* id = line + 11;
        id += strspn(id, " \t");
        uint32_t peer;
        if (credentialPeerID(id, strlen(id), peer) && credentialsForgetSta(peer))
            Serial.println(F("[ACCESS] STA peer removed. Reboot to apply."));
        else Serial.println(F("[ACCESS] STA removal failed."));
        return true;
    }
    return false;
}

static void serialProcessLine(const char* line) {
    while (*line == ' ' || *line == '\t') line++;
    if (!*line) return;
    if (credentialsSerialCommand(line)) return;
    if (strcmp(line, "IDENTITY") == 0) {
        char fingerprint[2 * AUTH_HASH_SIZE + 1];
        if (g_authReady && authFingerprint(g_authPublicKey, fingerprint))
            Serial.printf("[AUTH] %08X %s\n", (unsigned)myID, fingerprint);
        else Serial.println(F("[AUTH] identita non disponibile"));
        return;
    }
    if (strncmp(line, "TRUST ", 6) == 0) {
        const char* args = line + 6;
        args += strspn(args, " \t");
        const size_t idLen = strcspn(args, " \t");
        char idText[11];
        uint32_t peer;
        if (!args[idLen] || idLen >= sizeof(idText)) {
            Serial.println(F("uso: TRUST <id_hex> <fingerprint_SHA256>"));
            return;
        }
        memcpy(idText, args, idLen);
        idText[idLen] = '\0';
        const char* fingerprint = args + idLen;
        fingerprint += strspn(fingerprint, " \t");
        Serial.println(parseHex32(idText, &peer) && peerTrustPending(peer, fingerprint)
            ? F("[AUTH] pin salvato") : F("[AUTH] TRUST rifiutato"));
        return;
    }
    if (strncmp(line, "UNTRUST ", 8) == 0) {
        uint32_t peer;
        const char* id = line + 8;
        id += strspn(id, " \t");
        Serial.println(parseHex32(id, &peer) && peerUntrust(peer)
            ? F("[AUTH] pin e sessione eliminati") : F("[AUTH] UNTRUST rifiutato"));
        return;
    }
    const char emergencyCommand[] = "EMERGENCY-PLAINTEXT";
    const size_t commandLen = strcspn(line, " \t");
    if (commandLen == sizeof(emergencyCommand) - 1 && strncmp(line, emergencyCommand, commandLen) == 0) {
        const char* action = line + commandLen;
        action += strspn(action, " \t");
        const size_t actionLen = strcspn(action, " \t");
        const char* args = action + actionLen;
        args += strspn(args, " \t");
        if (actionLen == 4 && strncmp(action, "CHAT", 4) == 0) {
            serialSendDirect(SendMode::EmergencyPlaintext, MSG_CHAT, args,
                             "uso: EMERGENCY-PLAINTEXT CHAT <id_hex> <msg>");
        } else if (actionLen == 3 && strncmp(action, "SOS", 3) == 0) {
            serialSendDirect(SendMode::EmergencyPlaintext, MSG_SOS_MEDIC, args,
                             "uso: EMERGENCY-PLAINTEXT SOS <id_hex>");
        } else {
            Serial.println(F("uso: EMERGENCY-PLAINTEXT CHAT <id_hex> <msg> oppure SOS <id_hex>"));
        }
        return;
    }
    char cmd = line[0];
    const char* a1 = line + 1;
    while (*a1 == ' ' || *a1 == '\t') a1++;

    switch (cmd) {
        case 'H': {
            uint32_t id;
            if (!parseHex32(a1, &id)) { Serial.println(F("uso: H <id_hex>")); return; }
            if (!initiateHandshake(id)) Serial.println(F("[AUTH] impossibile avviare lo scambio"));
            break;
        }
        case 'a': {
            bool any = false;
            for (const auto& candidate : g_pending) {
                if (authAwaitingApproval(candidate) && peerAcceptPending(candidate.peerID)) { any = true; break; }
            }
            if (!any) Serial.println(F("nessun pending con pin; usa A e TRUST dopo verifica"));
            break;
        }
        case 'r': {
            bool any = false;
            for (const auto& candidate : g_pending) {
                if (candidate.active && peerRejectPending(candidate.peerID)) { any = true; break; }
            }
            if (!any) Serial.println(F("nessun pending da rifiutare"));
            break;
        }
        case 'A': {
            bool any = false;
            for (const auto& candidate : g_pending) {
                if (!authAwaitingApproval(candidate)) continue;
                authPrintCandidate(candidate);
                any = true;
            }
            if (!any) Serial.println(F("nessun fingerprint in attesa"));
            break;
        }
        case 'C': {
            if (commandLen != 1) { Serial.println(F("uso: C <id_hex> <msg>")); return; }
            serialSendDirect(SendMode::Encrypted, MSG_CHAT, a1, "uso: C <id_hex> <msg>");
            break;
        }
        case 'S': {
            if (commandLen != 1) { Serial.println(F("uso: S <id_hex>")); return; }
            serialSendDirect(SendMode::Encrypted, MSG_SOS_MEDIC, a1, "uso: S <id_hex>");
            break;
        }
        case 'B': {
            if (commandLen != 1) { Serial.println(F("uso: B <msg>")); return; }
            const SendResult result = sendUserMessage(SendMode::Broadcast, MSG_CHAT, BROADCAST_ID,
                                                      (const uint8_t*)a1, strlen(a1));
            Serial.printf("[TX] %s\n", sendResultText(result));
            break;
        }
        case 'O': {
            char buf[256];
            strncpy(buf, a1, sizeof(buf) - 1); buf[sizeof(buf) - 1] = 0;
            char* p1 = strchr(buf, ' ');
            if (!p1) { Serial.println(F("uso: O <id_hex> <h1,h2|-> <msg>")); return; }
            *p1 = 0;
            char* p2 = strchr(p1 + 1, ' ');
            if (!p2) { Serial.println(F("uso: O <id_hex> <h1,h2|-> <msg>")); return; }
            *p2 = 0;
            uint32_t target;
            if (!parseHex32(buf, &target)) { Serial.println(F("bad target")); return; }
            uint32_t hops[ONION_MAX_HOPS - 1];
            uint8_t nHops = 0;
            if (*(p1 + 1) && strcmp(p1 + 1, "-") != 0) {
                char* save = nullptr;
                char* tok = strtok_r(p1 + 1, ",", &save);
                while (tok && nHops < ONION_MAX_HOPS - 1) {
                    uint32_t v = strtoul(tok, nullptr, 16);
                    if (v) hops[nHops++] = v;
                    tok = strtok_r(nullptr, ",", &save);
                }
            }
            const char* msg = p2 + 1;
            const SendResult result = onionSend(MSG_CHAT, target, (const uint8_t*)msg, strlen(msg),
                                                hops, nHops, true);
            Serial.printf("[ONION] %s\n", result == SendResult::Accepted ? "queued" : sendResultText(result));
            break;
        }
        case 'M': {
            g_policy = (g_policy + 1) & 0x03;
            Serial.printf("policy=%s\n", policyName(g_policy));
            break;
        }
        case 'F': {
            uint32_t id;
            if (!parseHex32(a1, &id)) { Serial.println(F("uso: F <id_hex>")); return; }
            peerForget(id);
            Serial.printf("forget %08X\n", id);
            break;
        }
        case 'X': {
            uint32_t id;
            if (!parseHex32(a1, &id)) { Serial.println(F("uso: X <id_hex>")); return; }
            peerForget(id);
            addBlocklist(id);
            Serial.printf("blocked %08X\n", id);
            break;
        }
        case 'Z': {
            memset(peers, 0, sizeof(peers));
            memset(g_pending, 0, sizeof(g_pending));
            Serial.println(F("peers e pending azzerati"));
            break;
        }
        case 'Y': {
            g_bleScanEnabled = !g_bleScanEnabled;
            Serial.printf("BLE central scan %s\n", g_bleScanEnabled ? "ON" : "OFF");
            if (!g_bleScanEnabled) {
                for (int i = 0; i < BLE_MAX_CENTRALS; i++) {
                    if (g_bleCentrals[i].active) {
                        if (g_bleCentrals[i].client) g_bleCentrals[i].client->disconnect();
                        delete g_bleCentrals[i].client;
                        memset(&g_bleCentrals[i], 0, sizeof(BleCentralLink));
                    }
                }
            }
            break;
        }
        case 'R': {
            g_radioRestartRequested.store(true);
            Serial.println(F("[RADIO] restart RX requested"));
            break;
        }
        case 'p': {
            int n = 0;
            for (int i = 0; i < MAX_PEERS; i++) {
                if (peers[i].state == PEER_NONE) continue;
                Serial.printf("peer %08X [%s] via=%s x25519=%d\n",
                              peers[i].peerID, peerStateName(peers[i].state),
                              protoName(peers[i].lastSeenProto),
                              peers[i].has_x25519_pk);
                n++;
            }
            if (n == 0) Serial.println(F("nessun peer"));
            break;
        }
        case 'P': {
            Serial.printf("policy=%s wl=%u bl=%u\n",
                          policyName(g_policy), g_whitelist_count, g_blocklist_count);
            break;
        }
        case 'W': {
            Serial.printf("LoRa:%d WiFi:%d BT:%d bleConn:%d centrals:%d/%d scan:%d\n",
                          g_loraReady, g_wifiReady.load(), g_btReady, g_bleCentralConnected,
                          g_bleCentrals[0].active + g_bleCentrals[1].active,
                          BLE_MAX_CENTRALS, g_bleScanEnabled);
            Serial.printf("WiFi STA:%s IP:%s AP clients:%u main stack low-water:%u bytes\n", wifiStaStateName(),
                          g_wifiStaRouteReady.load() ? WiFi.localIP().toString().c_str() : "no",
                          (unsigned)WiFi.softAPgetStationNum(), (unsigned)uxTaskGetStackHighWaterMark(nullptr));
            if (g_wifiReady.load()) Serial.printf("Web UI http://%s\n", WiFi.softAPIP().toString().c_str());
            Serial.printf("Access credentials: %s%s\n", credentialsReady() ? "ready" : "unavailable",
                          g_accessChangesPending ? " (reboot pending)" : "");
            break;
        }
        case 'i': {
            Serial.printf("FEC=%u INT=%u foreign=%lu crc=%lu\n",
                          DynamicFEC(interference_level), interference_level,
                          (unsigned long)foreign_packets_count,
                          (unsigned long)crc_error_count);
            break;
        }
        case 'h': {
            if (commandLen != 1 || *a1) { Serial.println(F("uso: h")); return; }
            const char* m = "Hello world";
            const SendResult result = sendUserMessage(SendMode::Broadcast, MSG_CHAT, BROADCAST_ID,
                                                      (const uint8_t*)m, strlen(m));
            Serial.printf("[TX] %s\n", sendResultText(result));
            break;
        }
        case 'k': Serial.println(g_kyber_ready ? F("[KYBER] PK ready") : F("[KYBER] unavailable")); break;
        case 'x': Serial.println(g_x25519_ready ? F("[X25519] PK ready") : F("[X25519] unavailable")); break;
        case '?': serialHelp(); break;
        default:
            Serial.printf("cmd '%c' sconosciuto. usa '?'\n", cmd);
            break;
    }
}

static void serialTick() {
    while (Serial.available()) {
        char c = Serial.read();
        if (c == '\n' || c == '\r') {
            if (s_cmdTooLong) {
                Serial.println(F("[TX] Riga di comando troppo lunga"));
            } else if (s_cmdLen > 0) {
                s_cmdBuf[s_cmdLen] = 0;
                serialProcessLine(s_cmdBuf);
            }
            mbedtls_platform_zeroize(s_cmdBuf, sizeof(s_cmdBuf));
            s_cmdLen = 0;
            s_cmdTooLong = false;
        } else if (s_cmdLen < sizeof(s_cmdBuf) - 1) {
            s_cmdBuf[s_cmdLen++] = c;
        } else {
            s_cmdTooLong = true;
        }
    }
}

// ============================================================================
// 28. SLEEP
// ============================================================================
static bool sleepWorkPending() {
    if (g_radioRestartRequested.load() || (txQueue && uxQueueMessagesWaiting(txQueue)) ||
        (bleRxQueue && uxQueueMessagesWaiting(bleRxQueue))) return true;
    for (const auto& message : outgoing) if (message.active) return true;
    for (const auto& tracker : g_onionTrackers) if (tracker.active) return true;
    for (const auto& pending : g_pending) if (pending.active) return true;
    return false;
}

static bool canEnterSleep() {
    DisplayLock display;
    if (!display || isSosAlertActive(nowMs())) return false;
    return nowMs() - lastActivity.load() >= SLEEP_IDLE_MS && digitalRead(BUTTON_PIN) == HIGH && !sleepWorkPending();
}

static bool parkRadioForSleep() {
    if (!g_loraReady || !radioTaskHandle) return false;
    g_radioSleepState.store(RadioSleepState::Requested);
    const uint32_t started = nowMs();
    do {
        const RadioSleepState state = g_radioSleepState.load();
        if (state == RadioSleepState::Parked) return true;
        if (state == RadioSleepState::Failed) return false;
        vTaskDelay(pdMS_TO_TICKS(10));
    } while (nowMs() - started < RADIO_PARK_TIMEOUT_MS);
    return false;
}

static void resumeRadioAfterSleepAbort() {
    g_radioSleepState.store(RadioSleepState::Running);
    g_sleepQuiescing.store(false);
}

static bool armWakeSources() {
    const gpio_num_t radioCs = (gpio_num_t)LORA_CS;
    const gpio_num_t radioReset = (gpio_num_t)LORA_RST;
    if (rtc_gpio_pullup_en(BUTTON_PIN) != ESP_OK || rtc_gpio_pulldown_dis(BUTTON_PIN) != ESP_OK ||
        esp_sleep_enable_ext0_wakeup(BUTTON_PIN, 0) != ESP_OK ||
        esp_sleep_enable_ext1_wakeup_io(1ULL << RADIO_DIO1_PIN, ESP_EXT1_WAKEUP_ANY_HIGH) != ESP_OK ||
        esp_sleep_enable_timer_wakeup(SLEEP_TIMER_US) != ESP_OK ||
        gpio_set_level(radioCs, 1) != ESP_OK || gpio_set_level(radioReset, 1) != ESP_OK ||
        gpio_hold_en(radioCs) != ESP_OK || gpio_hold_en(radioReset) != ESP_OK) {
        esp_sleep_disable_wakeup_source(ESP_SLEEP_WAKEUP_ALL);
        gpio_hold_dis(radioCs);
        gpio_hold_dis(radioReset);
        return false;
    }
    gpio_deep_sleep_hold_en();
    return true;
}

static void enterSleep() {
    static uint32_t lastAttempt = 0;
    {
        StateLock state;
        if (!state || !g_loraReady || nowMs() - lastAttempt < 1000 || !canEnterSleep()) return;
        lastAttempt = nowMs();
        g_sleepQuiescing.store(true);
    }
    if (g_bleCentralBusy.load() || !parkRadioForSleep()) {
        resumeRadioAfterSleepAbort();
        return;
    }
    updateUI("SLEEP", "bye");
    delay(200);
    {
        StateLock state;
        if (!state || !canEnterSleep() || digitalRead(RADIO_DIO1_PIN) == HIGH) {
            resumeRadioAfterSleepAbort();
            return;
        }
        if (!armWakeSources()) {
            Serial.println("[SLEEP] wake source setup failed");
            resumeRadioAfterSleepAbort();
            return;
        }
        g_rtcClockCheckpoint = peerClockMs();
        DisplayLock display;
        g_displayShuttingDown = true;
        oled.ssd1306_command(SSD1306_DISPLAYOFF);
    }
    Serial.println("[SLEEP] armed: GPIO0 LOW, GPIO14 HIGH, timer 60s");
    Serial.flush();
    server.end();
    WiFi.disconnect(true);
    WiFi.mode(WIFI_OFF);
    if (g_btReady) BLEDevice::deinit(true);
    esp_deep_sleep_start();
}

static void releaseWakePins() {
    const gpio_num_t radioCs = (gpio_num_t)LORA_CS;
    const gpio_num_t radioReset = (gpio_num_t)LORA_RST;
    gpio_set_level(radioCs, 1);
    gpio_set_level(radioReset, 1);
    gpio_set_direction(radioCs, GPIO_MODE_OUTPUT);
    gpio_set_direction(radioReset, GPIO_MODE_OUTPUT);
    gpio_deep_sleep_hold_dis();
    gpio_hold_dis(radioCs);
    gpio_hold_dis(radioReset);
    rtc_gpio_hold_dis(BUTTON_PIN);
    rtc_gpio_hold_dis(RADIO_DIO1_PIN);
    rtc_gpio_deinit(BUTTON_PIN);
    rtc_gpio_deinit(RADIO_DIO1_PIN);
    pinMode(BUTTON_PIN, INPUT_PULLUP);
    pinMode(RADIO_DIO1_PIN, INPUT);
}

static void printWakeReason() {
    esp_sleep_wakeup_cause_t r = esp_sleep_get_wakeup_cause();
    switch (r) {
        case ESP_SLEEP_WAKEUP_EXT0:  Serial.println("[BOOT] wake: button"); break;
        case ESP_SLEEP_WAKEUP_EXT1:  Serial.println("[BOOT] wake: LoRa DIO1 (retry trigger packet)"); break;
        case ESP_SLEEP_WAKEUP_TIMER: Serial.println("[BOOT] wake: timer"); break;
        default: Serial.printf("[BOOT] wake: %d\n", r); break;
    }
}

// ============================================================================
// 29. SETUP
// ============================================================================
static bool setupRadio() {
    Serial.println("[RADIO] init");
    spi.begin(LORA_SCK, LORA_MISO, LORA_MOSI, LORA_CS);
    pinMode(LORA_CS, OUTPUT);  digitalWrite(LORA_CS, HIGH);
    pinMode(LORA_RST, OUTPUT); digitalWrite(LORA_RST, LOW); delay(100);
                               digitalWrite(LORA_RST, HIGH); delay(200);
    pinMode(LORA_BUSY, INPUT);
    delay(50);
    int st = radio.begin(868.0, 125.0, 9, DynamicFEC(interference_level), 0x12, 10, 8);
    if (st != RADIOLIB_ERR_NONE) { Serial.printf("[RADIO] err=%d\n", st); return false; }
    radio.setCRC(true);
    radio.setOutputPower(10);
    delay(50);
    st = radio.startReceive();
    if (st != RADIOLIB_ERR_NONE) { Serial.printf("[RADIO] RX err=%d\n", st); return false; }
    g_loraReady = true;
    Serial.println("[RADIO] ready");
    return true;
}

static void setupOLED() {
    pinMode(OLED_PWR, OUTPUT); digitalWrite(OLED_PWR, LOW); delay(300);
    pinMode(OLED_RST, OUTPUT); digitalWrite(OLED_RST, LOW); delay(100);
                               digitalWrite(OLED_RST, HIGH); delay(200);
    Wire.begin(OLED_SDA, OLED_SCL);
    Wire.setClock(100000);
    delay(100);
    oled.begin(SSD1306_SWITCHCAPVCC, 0x3C, false, false);
    oled.clearDisplay();
    oled.setTextSize(1);
    oled.setTextColor(SSD1306_WHITE);
    oled.setCursor(0, 0);
    oled.println("Qorlyn boot...");
    oled.display();
}

// ============================================================================
// 30. MAIN TASK (sostituisce loop() per avere 16 KB di stack)
// ============================================================================
static void mainTask(void*) {
    for (;;) {
        if (nowMs() - lastActivity.load() >= SLEEP_IDLE_MS) enterSleep();

        // Processa pacchetti BLE ricevuti (dequeued dalle callback NimBLE)
        GPacket bp;
        while (xQueueReceive(bleRxQueue, &bp, 0) == pdTRUE)
            handleReceivedPacketFromProto(bp, PROTO_BT);

        {
            StateLock state;
            if (state) {
                outgoingTick();
                rxSlotsSweep();
                peersSweep();
                onionTrackerSweep();
                heartbeatTick();
                serialTick();
            }
        }
        wifiDataTick();
        wifiStaTick();

        {
            StateLock state;
            if (state) {
                if (nowMs() < g_plaintextWarnUntil) updateUI("PLAINTEXT!", "msg in chiaro");
                else {
                    int pend = 0;
                    for (const auto& candidate : g_pending) if (authAwaitingApproval(candidate)) pend++;
                    char b[24];
                    if (pend) { snprintf(b, sizeof(b), "%d richieste", pend); updateUI("PENDING", b); }
                    else { snprintf(b, sizeof(b), "via %s", protoName(g_lastRxProto)); updateUI("READY", b); }
                }
            }
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

void setup() {
    releaseWakePins();
    Serial.begin(115200);
    delay(300);
    Serial.println("\n=== Qorlyn ===");
    Serial.printf("GPacket=%u Peer=%u\n", (unsigned)sizeof(GPacket), (unsigned)sizeof(PeerSession));

    restoreRtcState(esp_reset_reason());

    myID = g_myID ? g_myID : generateDeviceID();
    g_myID = myID;
    Serial.printf("myID=%08X policy=%s\n", myID, policyName(g_policy));

    stateMutex = xSemaphoreCreateRecursiveMutex();
    g_displayMutex = xSemaphoreCreateMutexStatic(&g_displayMutexStorage);
    txQueue    = xQueueCreate(16, sizeof(TxRequest));
    bleRxQueue = xQueueCreate(8, sizeof(GPacket));

    memset(g_pending, 0, sizeof(g_pending));
    memset(rxSlots, 0, sizeof(rxSlots));
    memset(rxReceipts, 0, sizeof(rxReceipts));
    memset(outgoing, 0, sizeof(outgoing));
    memset(g_onionTrackers, 0, sizeof(g_onionTrackers));
    memset(g_bleCentrals, 0, sizeof(g_bleCentrals));

    setupOLED();
    printWakeReason();
    if (!setupRadio()) updateUI("ERROR", "radio fail");

    if (credentialsSetup()) Serial.println("[ACCESS] Use CREDENTIALS locally to read active AP and Web passwords.");
    else Serial.println("[ACCESS] WiFi and Web unavailable; use RESET-CREDENTIALS locally for recovery.");
    wifiSetup();
    bleSetup();
    // Hardware RF supplies entropy before long-term and handshake key generation.
    if (g_wifiReady || g_btReady) {
        kyberEnsureKeypair();
        x25519EnsureKeypair();
        g_authReady = g_kyber_ready && g_x25519_ready && authLoadStore();
    }
    if (!g_authReady) Serial.println("[AUTH] identity, trust storage or local key unavailable");
    for (auto& session : peers) {
        if (!g_authReady || g_authIdentityCreated || !authPinFor(session.peerID)) session = {};
    }
    setupWeb();
    wifiStaStart();

    lastActivity = nowMs();
    updateUI("READY", policyName(g_policy));
    // ML-KEM encapsulation alone uses about 7.6 KiB before receive and handshake frames.
    xTaskCreatePinnedToCore(radioTask, "radio", 16384, nullptr, 2, &radioTaskHandle, 1);
    xTaskCreatePinnedToCore(mainTask, "main", 16384, nullptr, 2, nullptr, 1);
    Serial.println("[BOOT] pronto. digita '?' per i comandi");
}

void loop() {
    // Tutto il lavoro gira su mainTask (stack 16 KB)
    // loopTask di Arduino resta solo per compatibilita'
    vTaskDelay(pdMS_TO_TICKS(1000));
}
