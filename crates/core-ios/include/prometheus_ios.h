#ifndef PROMETHEUS_IOS_H
#define PROMETHEUS_IOS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct PrometheusIosHandle PrometheusIosHandle;

typedef void (*PrometheusEgressPacketCallback)(
    void *user_ctx,
    const uint8_t *data,
    size_t len
);

/**
 * Initializes tracing subscriber once per process (safe to call repeatedly).
 */
void prometheus_ios_init_logging(void);

/**
 * Starts a mobile Prometheus Engine handle backed by `config_path` (App Group shared config.yaml).
 * On failure returns NULL and writes a newly allocated error string into `*err_out`
 * (caller must free with `prometheus_ios_string_free`).
 */
PrometheusIosHandle *prometheus_ios_engine_create(
    const char *config_path,
    char **err_out
);

/**
 * Cleanly shuts down the engine, stops any active packet tunnel, and frees the handle.
 */
void prometheus_ios_engine_destroy(PrometheusIosHandle *handle);

/**
 * Starts the userspace `netstack-smoltcp` packet tunnel inside `NEPacketTunnelProvider`.
 * Egress IP packets are delivered in batches via `on_egress_packet(user_ctx, data, len)`,
 * framed as consecutive `[uint32_t little-endian len][packet bytes]` entries.
 */
bool prometheus_ios_tunnel_start(
    PrometheusIosHandle *handle,
    uint16_t mtu,
    PrometheusEgressPacketCallback on_egress_packet,
    void *user_ctx,
    char **err_out
);

/**
 * Non-blocking injection of an ingress L3 IPv4/IPv6 packet from `NEPacketTunnelFlow.readPackets`.
 */
bool prometheus_ios_tunnel_inject_packet(
    const PrometheusIosHandle *handle,
    const uint8_t *data,
    size_t len
);

/**
 * Stops the active userspace packet tunnel without destroying the engine handle.
 */
void prometheus_ios_tunnel_stop(PrometheusIosHandle *handle);

/**
 * Unified JSON RPC entry point shared by both Main App and PacketTunnel Extension.
 * Input: UTF-8 JSON object `{"op": "...", ...}`.
 * Output: newly allocated UTF-8 JSON string `{"ok": true, "data": ...}` or `{"ok": false, "error": "..."}`.
 * Caller MUST free the returned string with `prometheus_ios_string_free`.
 */
char *prometheus_ios_rpc(
    PrometheusIosHandle *handle,
    const char *req_json
);

/**
 * Frees any C string allocated by `prometheus_ios_*`.
 */
void prometheus_ios_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* PROMETHEUS_IOS_H */
