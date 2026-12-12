#ifndef MAIN_H
#define MAIN_H

// standrard includes
#include <stdio.h>

// esp includes
#include "esp_now.h"

// cryptography includes
#include "crypto_main.h"

/* Radio Role. Uncomment one or the other, not both. */
#define RADIO_CLIENT
// #define RADIO_SERVER

// Enable data collection by uncommenting this line
// #define RUN_BENCHMARKS 

// hardware macros
#define HIGH 1
#define LOW 0

// hardware definition macros
#define LED_PIN 21

// espnow macros
#define ESPNOW_QUEUE_SIZE 6
#define IS_BROADCAST_ADDR(addr) (memcmp(addr, BROADCAST_MAC, ESP_NOW_ETH_ALEN) == 0)

// espnow packet definitions
#define PLAINTEXT_LEN 250
#define ENCRYPTED_PACKET_SIZE CRYPT_DATA_FIXED_LEN + PLAINTEXT_LEN + CRYPT_TAG_LEN

/**
 * ------------------------------------DISCLAIMER--------------------------------------------- 
 * WARNING!!!
 * 
 * THIS IS A PROOF OF CONCEPT CODE AND TYPICALLY SECRET KEYS ARE NOT NOT SHARED!
 * NEVER SHARE YOUR ACTUAL PRIVATE KEY AS IT COULD COMPROMISE YOUR PROJECT AND ANY RESOURCES ATTACHED
 * SHARING YOUR PRIVATE KEY COULD LEAD TO MAJOR SECURITY FLAWS 
 * 
 * Good practice is to load it from an environment variable or a local file and **never** uploaded anywhere.
 * ------------------------------------DISCLAIMER--------------------------------------------- 
 */
#if defined( RADIO_CLIENT )
static const uint8_t device_private_key[64] = {
    // ADD YOUR RADIO CLIENT KEY HERE
};
static const uint8_t device_public_key[32] = {
    // ADD YOUR RADIO CLIENT KEY HERE
};
#elif defined( RADIO_SERVER )
static const uint8_t device_private_key[64] = {
    // ADD YOUR RADIO SERVER KEY HERE
};
static const uint8_t device_public_key[32] = {
    // ADD YOUR RADIO SERVER KEY HERE
};
#endif

/* ESPNOW Handling Structs */
typedef enum
{
    ESPNOW_SEND_CB_EVT,
    ESPNOW_RECV_CB_EVT,
} espnow_event_id_t;

typedef struct
{
    uint8_t mac_addr[ESP_NOW_ETH_ALEN];
    esp_now_send_status_t status;
} espnow_event_send_cb_t;

typedef struct
{
    uint8_t mac_addr[ESP_NOW_ETH_ALEN];
    uint8_t *data;
    int data_len;
} espnow_event_recv_cb_t;

typedef union
{
    espnow_event_send_cb_t send_cb;
    espnow_event_recv_cb_t recv_cb;
} espnow_event_info_t;


/* When ESPNOW sending or receiving callback function is called, post event to ESPNOW task. */
typedef struct
{
    espnow_event_id_t id;
    espnow_event_info_t info;
} espnow_event_t;

/**
 * @brief 
    ESPNOW_DATA_BROADCAST,
    ESPNOW_DATA_UNICAST,
    ESPNOW_DATA_MAX,
 */
typedef enum
{
    ESPNOW_DATA_BROADCAST,
    ESPNOW_DATA_UNICAST,
    ESPNOW_DATA_MAX,
} espnow_radio_mode_t;

/*------------------------------------------- CRYPTOGRAPIC DATA AND PRIMITAVES ----------------------------------------------------*/

/**
 * @brief States to control 
 */
typedef enum
{
    AWAIT,
    DISCOVER,
    AUTH,
    SESSION_OK
} espnow_crypto_state_t;

/*
caches information about the current session between loops. 
*/
typedef struct {
    uint8_t espnow_peer_addr[ESP_NOW_ETH_ALEN]; // who do we send to
    espnow_crypto_state_t espnow_crypto_state;  // tracks what state the cryptographic protocl is in
    crypt_session_t session;

    uint8_t hello_packet[CRYPT_HELLO_LEN];
    uint8_t auth_packet[CRYPT_AUTH_LEN];
    uint8_t encrypted_packet[ENCRYPTED_PACKET_SIZE];
    size_t encrypted_len, decrypted_len;
    bool ready;
} espnow_communication_params_t;

#endif /* MAIN_H */