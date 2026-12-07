#ifndef JIMMYPROOF_TUNNEL_H
#define JIMMYPROOF_TUNNEL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct JpTunnelHandle JpTunnelHandle;
typedef void (*JpPacketCallback)(void *ctx, const uint8_t *data, size_t len);
typedef void (*JpEventCallback)(void *ctx);

JpTunnelHandle *jp_tunnel_start(
    const char *config_json_utf8,
    JpPacketCallback on_downstream_packet,
    JpEventCallback on_disconnected,
    JpEventCallback on_release_ctx,
    void *user_ctx,
    uint8_t *out_ipv4_4bytes,
    uint16_t *out_mtu,
    char **out_err_utf8
);
int32_t jp_tunnel_send_packet(JpTunnelHandle *handle, const uint8_t *data, size_t len);
/// If this session completed initial enrollment, returns updated client profile JSON with pinned server keys (free with `jp_free_string`), else NULL.
char *jp_tunnel_take_pinned_profile(JpTunnelHandle *handle);
void jp_tunnel_stop(JpTunnelHandle *handle);

/// Mint a fresh P-384 + ML-DSA-87 identity bundle in RAM and render Lean-verified `cloud-init.yaml`.
/// Returns 0 on success and populates `*out_client_json` and `*out_cloud_init_yaml` (free with `jp_free_string`).
int32_t jp_mint_identity(
    const char *peer_name_utf8,
    const char *release_url_utf8,
    const char *release_sha512_utf8,
    char **out_client_json,
    char **out_cloud_init_yaml
);
void jp_free_string(char *s);

#ifdef __cplusplus
}
#endif
#endif
