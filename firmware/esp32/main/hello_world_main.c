#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "nvs_flash.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "ssd1306.h"

#include "lwip/sockets.h"
#include "lwip/inet.h"

#include "wifinexus_config.h"

static const char *TAG = "WIFINEXUS";

static volatile bool wifi_connected = false;
static volatile bool wifi_reconnect_needed = false;
static volatile bool server_connected = false;
static volatile bool security_alert = false;

static i2c_master_bus_handle_t oled_bus = NULL;
static ssd1306_handle_t oled_display = NULL;


/* ---------------- HARDWARE LED INDICATORS ---------------- */

static void set_indicators_idle(void)
{
    gpio_set_level(GREEN_LED, 0);
    gpio_set_level(RED_LED, 0);
}

static void set_indicators_safe(void)
{
    security_alert = false;
    gpio_set_level(RED_LED, 0);
    gpio_set_level(GREEN_LED, 1);
}

static void set_indicators_alert(void)
{
    security_alert = true;
    gpio_set_level(GREEN_LED, 0);
    gpio_set_level(RED_LED, 1);
}


/* ---------------- OLED INITIALIZATION ---------------- */

static void oled_init(void)
{
    ESP_LOGI("OLED", "Initializing SSD1306 OLED on SDA=%d SCL=%d (0x%02X)...",
             OLED_SDA, OLED_SCL, OLED_ADDRESS);

    i2c_master_bus_config_t bus_config = {
        .i2c_port = I2C_NUM_0,
        .sda_io_num = OLED_SDA,
        .scl_io_num = OLED_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };

    esp_err_t result = i2c_new_master_bus(&bus_config, &oled_bus);
    if (result != ESP_OK) {
        ESP_LOGE("OLED", "I2C initialization failed: %s", esp_err_to_name(result));
        return;
    }

    ssd1306_config_t config = {
        .bus = SSD1306_I2C,
        .width = 128,
        .height = 64,
        .iface.i2c = {
            .port = I2C_NUM_0,
            .addr = OLED_ADDRESS,
            .rst_gpio = GPIO_NUM_NC,
        },
    };

    result = ssd1306_new_i2c(&config, &oled_display);
    if (result != ESP_OK) {
        ESP_LOGE("OLED", "Display initialization failed: %s", esp_err_to_name(result));
        return;
    }

    ssd1306_clear(oled_display);
    ssd1306_draw_text(oled_display, 0, 0, "WIFINEXUS", true);
    ssd1306_draw_text(oled_display, 0, 16, "Initializing...", true);
    ssd1306_display(oled_display);

    ESP_LOGI("OLED", "OLED initialized successfully!");
}


/* ---------------- OLED STATUS UPDATE TASK ---------------- */

static void oled_status_task(void *parameter)
{
    (void)parameter;

    while (1) {
        if (oled_display != NULL) {
            ssd1306_clear(oled_display);

            ssd1306_draw_text(oled_display, 0, 0, "WIFINEXUS", true);

            ssd1306_draw_text(
                oled_display, 0, 16,
                wifi_connected ? "WIFI: CONNECTED" : "WIFI: DISCONNECTED",
                true);

            ssd1306_draw_text(
                oled_display, 0, 32,
                server_connected ? "SERVER: ONLINE" : "SERVER: OFFLINE",
                true);

            if (security_alert) {
                ssd1306_draw_text(oled_display, 0, 48, "STATUS: ALERT", true);
            } else if (server_connected) {
                ssd1306_draw_text(oled_display, 0, 48, "STATUS: SAFE", true);
            } else {
                ssd1306_draw_text(oled_display, 0, 48, "STATUS: WAITING", true);
            }

            ssd1306_display(oled_display);
        }

        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}


/* ---------------- WIFI EVENT & BACKOFF RECONNECT ---------------- */

static void wifi_event_handler(
    void *arg,
    esp_event_base_t event_base,
    int32_t event_id,
    void *event_data)
{
    (void)arg;

    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();

    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_connected = false;
        server_connected = false;
        security_alert = false;
        set_indicators_idle();

        /* Defer reconnect to dedicated backoff task to avoid tight reconnect loops */
        wifi_reconnect_needed = true;
        ESP_LOGW(TAG, "Wi-Fi disconnected. Scheduling controlled reconnect...");

    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
        wifi_connected = true;
        wifi_reconnect_needed = false;
        ESP_LOGI(TAG, "Wi-Fi connected! IP: " IPSTR, IP2STR(&event->ip_info.ip));
    }
}

static void wifi_reconnect_task(void *parameter)
{
    (void)parameter;
    uint32_t delay_ms = RECONNECT_MIN_DELAY_MS;

    while (1) {
        if (wifi_reconnect_needed && !wifi_connected) {
            ESP_LOGW(TAG, "Attempting Wi-Fi reconnect in %lu ms...", (unsigned long)delay_ms);
            vTaskDelay(pdMS_TO_TICKS(delay_ms));

            if (wifi_reconnect_needed && !wifi_connected) {
                esp_wifi_connect();
                delay_ms = (delay_ms < RECONNECT_MAX_DELAY_MS)
                               ? (delay_ms + 2000)
                               : RECONNECT_MAX_DELAY_MS;
            }
        } else {
            delay_ms = RECONNECT_MIN_DELAY_MS;
            vTaskDelay(pdMS_TO_TICKS(1000));
        }
    }
}


/* ---------------- JAVA COMMAND PROCESSING ---------------- */

static void send_text_line(int sock, const char *line)
{
    if (sock < 0 || line == NULL) {
        return;
    }
    send(sock, line, strlen(line), 0);
}

static void process_command(int sock, const char *command)
{
    if (strcmp(command, "ALERT") == 0) {
        set_indicators_alert();
        send_text_line(sock, "ACK:ALERT\n");
        ESP_LOGW(TAG, "SECURITY ALERT! Red LED ON, Green LED OFF");

    } else if (strcmp(command, "SAFE") == 0) {
        set_indicators_safe();
        send_text_line(sock, "ACK:SAFE\n");
        ESP_LOGI(TAG, "SYSTEM SAFE! Green LED ON, Red LED OFF");

    } else if (strcmp(command, "STATUS") == 0) {
        char status_reply[64];
        snprintf(status_reply, sizeof(status_reply),
                 "STATUS:WIFI=%d,ALERT=%d\n",
                 wifi_connected ? 1 : 0,
                 security_alert ? 1 : 0);
        send_text_line(sock, status_reply);
        ESP_LOGI(TAG, "Status reply sent: %s", status_reply);

    } else if (command[0] != '\0') {
        ESP_LOGW(TAG, "Unknown command ignored: %s", command);
    }
}


/* ---------------- MAIN APPLICATION ---------------- */

void app_main(void)
{
    /* Initialize NVS safely */
    esp_err_t nvs_err = nvs_flash_init();
    if (nvs_err == ESP_ERR_NVS_NO_FREE_PAGES || nvs_err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        nvs_err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(nvs_err);

    /* Initialize LEDs (Green LED = GPIO 18, Red LED = GPIO 19) */
    gpio_reset_pin(GREEN_LED);
    gpio_reset_pin(RED_LED);

    gpio_set_direction(GREEN_LED, GPIO_MODE_OUTPUT);
    gpio_set_direction(RED_LED, GPIO_MODE_OUTPUT);

    set_indicators_idle();

    /* Initialize OLED display */
    oled_init();
    if (oled_display != NULL) {
        xTaskCreate(oled_status_task, "oled_status", 3072, NULL, 4, NULL);
    }

    /* Initialize Wi-Fi station */
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event_handler, NULL));

    wifi_config_t wifi_config = {0};
    strncpy((char *)wifi_config.sta.ssid, WIFI_SSID, sizeof(wifi_config.sta.ssid) - 1);
    strncpy((char *)wifi_config.sta.password, WIFI_PASSWORD, sizeof(wifi_config.sta.password) - 1);

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());

    xTaskCreate(wifi_reconnect_task, "wifi_reconnect", 2048, NULL, 3, NULL);

    /* ---------------- TCP SERVER CONNECTION LOOP ---------------- */

    uint32_t tcp_retry_delay_ms = RECONNECT_MIN_DELAY_MS;

    while (1) {
        if (!wifi_connected) {
            vTaskDelay(pdMS_TO_TICKS(1000));
            continue;
        }

        int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
        if (sock < 0) {
            server_connected = false;
            ESP_LOGE(TAG, "Socket creation failed (errno=%d)", errno);
            vTaskDelay(pdMS_TO_TICKS(tcp_retry_delay_ms));
            continue;
        }

        struct timeval io_timeout = {
            .tv_sec = 5,
            .tv_usec = 0,
        };
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &io_timeout, sizeof(io_timeout));
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &io_timeout, sizeof(io_timeout));

        struct sockaddr_in server_addr = {0};
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(SERVER_PORT);
        server_addr.sin_addr.s_addr = inet_addr(SERVER_IP);

        ESP_LOGI(TAG, "Connecting to WIFINEXUS TCP server %s:%d...", SERVER_IP, SERVER_PORT);

        if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) != 0) {
            server_connected = false;
            ESP_LOGE(TAG, "TCP connection failed (errno=%d). Retrying in %lu ms",
                     errno, (unsigned long)tcp_retry_delay_ms);
            close(sock);

            vTaskDelay(pdMS_TO_TICKS(tcp_retry_delay_ms));
            tcp_retry_delay_ms = (tcp_retry_delay_ms < RECONNECT_MAX_DELAY_MS)
                                     ? (tcp_retry_delay_ms + 2000)
                                     : RECONNECT_MAX_DELAY_MS;
            continue;
        }

        /* Connected cleanly - reset backoff and enter SAFE state */
        tcp_retry_delay_ms = RECONNECT_MIN_DELAY_MS;
        server_connected = true;
        set_indicators_safe();

        ESP_LOGI(TAG, "Connected to WIFINEXUS Java TCP server!");

        char command_buffer[64];
        int command_length = 0;

        TickType_t last_send = xTaskGetTickCount();
        TickType_t last_ack_time = xTaskGetTickCount();
        bool connection_active = true;

        while (wifi_connected && connection_active) {
            fd_set read_fds;
            FD_ZERO(&read_fds);
            FD_SET(sock, &read_fds);

            struct timeval timeout = {
                .tv_sec = 0,
                .tv_usec = 200000,
            };

            int ready = select(sock + 1, &read_fds, NULL, NULL, &timeout);
            if (ready < 0) {
                ESP_LOGE(TAG, "Socket select error (errno=%d)", errno);
                break;
            }

            if (ready > 0 && FD_ISSET(sock, &read_fds)) {
                char received[64];
                int bytes = recv(sock, received, sizeof(received), 0);
                if (bytes <= 0) {
                    ESP_LOGW(TAG, "Java TCP server closed connection");
                    break;
                }

                for (int i = 0; i < bytes; i++) {
                    char ch = received[i];
                    if (ch == '\n') {
                        command_buffer[command_length] = '\0';
                        if (command_length > 0 && command_buffer[command_length - 1] == '\r') {
                            command_buffer[command_length - 1] = '\0';
                        }

                        /* Any valid frame proves server liveness */
                        last_ack_time = xTaskGetTickCount();

                        if (strcmp(command_buffer, "PONG") == 0) {
                            ESP_LOGD(TAG, "Heartbeat PONG received");
                        } else {
                            process_command(sock, command_buffer);
                        }
                        command_length = 0;

                    } else if (command_length < (int)sizeof(command_buffer) - 1) {
                        command_buffer[command_length++] = ch;
                    } else {
                        command_length = 0;
                        ESP_LOGW(TAG, "Command line too long; buffer reset");
                    }
                }
            }

            /* Periodic heartbeat PING every 5 seconds */
            TickType_t now = xTaskGetTickCount();
            if ((now - last_send) >= pdMS_TO_TICKS(HEARTBEAT_INTERVAL_MS)) {
                const char *ping_msg = "PING\n";
                int sent = send(sock, ping_msg, strlen(ping_msg), 0);
                if (sent <= 0) {
                    ESP_LOGW(TAG, "Heartbeat PING transmission failed");
                    connection_active = false;
                }
                last_send = now;
            }

            if ((now - last_ack_time) >= pdMS_TO_TICKS(HEARTBEAT_TIMEOUT_MS)) {
                ESP_LOGW(TAG, "Java server heartbeat timeout (%d ms)", HEARTBEAT_TIMEOUT_MS);
                connection_active = false;
            }
        }

        /* Clean disconnect before controlled reconnect */
        server_connected = false;
        security_alert = false;
        set_indicators_idle();
        close(sock);

        ESP_LOGW(TAG, "Disconnected from Java server. Reconnecting in %lu ms...",
                 (unsigned long)tcp_retry_delay_ms);
        vTaskDelay(pdMS_TO_TICKS(tcp_retry_delay_ms));
    }
}
