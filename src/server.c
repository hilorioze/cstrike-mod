#include <netinet/in.h>
#include <stddef.h>
#include <string.h>

#include "globals.h"
#include "goldsrc/abi.h"
#include "server.h"

enum {
  // NOLINTBEGIN(hicpp-signed-bitwise)
  DEFAULT_FEATURES = FEATURE_MODEL_INDEX | FEATURE_PLAYER_TRANSPARENCY |
                     FEATURE_PALLET_TRANSPARENCY | FEATURE_AUTO_RELOAD | FEATURE_AUTO_PISTOL |
                     FEATURE_HIDE_SERVER | FEATURE_AUTO_SHOTGUN | FEATURE_BHOP |
                     FEATURE_PASSABLE_BRUSH_TRANSPARENCY | FEATURE_AUTO_USE |
                     FEATURE_AUTO_FLASHLIGHT | FEATURE_SCREEN_FADE_TRANSPARENCY |
                     FEATURE_SMOKE_FIELD_TRANSPARENCY | FEATURE_USE_ASSIST | FEATURE_CEASEFIRE,
  // NOLINTEND(hicpp-signed-bitwise)
};

typedef struct {
  unsigned char rgubIp[4];
  unsigned short usPort;
} server_endpoint_t;

typedef struct {
  const server_endpoint_t* pEndpoints;
  size_t nCount;
  unsigned int uEnabledFeatures;
  unsigned int uDisabledFeatures;
} server_profile_t;

// servers with player models and visibility managed by server plugins
static const server_endpoint_t CUSTOM_MODEL_SERVERS[] = {
    {{46, 174, 48, 101}, 27015},   {{46, 174, 52, 97}, 27015},    {{167, 99, 129, 144}, 27015},
    {{204, 168, 182, 190}, 27015}, {{204, 168, 182, 190}, 27016}, {{204, 168, 182, 190}, 28255},
};

// servers supporting the `/buyammo` chat command
static const server_endpoint_t BUY_AMMO_SERVERS[] = {
    {{46, 174, 52, 2}, 27256},
    {{204, 168, 182, 190}, 27256},
};

static const server_profile_t SERVER_PROFILES[] = {
    {
        .pEndpoints = CUSTOM_MODEL_SERVERS,
        .nCount = sizeof(CUSTOM_MODEL_SERVERS) / sizeof(CUSTOM_MODEL_SERVERS[0]),
        // NOLINTNEXTLINE(hicpp-signed-bitwise)
        .uDisabledFeatures = FEATURE_MODEL_INDEX | FEATURE_PLAYER_TRANSPARENCY,
    },
    {
        .pEndpoints = BUY_AMMO_SERVERS,
        .nCount = sizeof(BUY_AMMO_SERVERS) / sizeof(BUY_AMMO_SERVERS[0]),
        .uEnabledFeatures = FEATURE_BUY_AMMO,
    },
};

static const server_profile_t* FindProfile(const netadr_t* pRemoteAddress) {
  for (size_t i = 0; i < sizeof(SERVER_PROFILES) / sizeof(SERVER_PROFILES[0]); i++) {
    const server_profile_t* profile = &SERVER_PROFILES[i];

    for (size_t j = 0; j < profile->nCount; j++) {
      const server_endpoint_t* pEndpoint = &profile->pEndpoints[j];
      if (memcmp(pRemoteAddress->ip, pEndpoint->rgubIp, sizeof(pEndpoint->rgubIp)) == 0 &&
          pRemoteAddress->port == htons(pEndpoint->usPort))
        return profile;
    }
  }

  return NULL;
}

static unsigned int ResolveFeatures(const netadr_t* pAddress) {
  const server_profile_t* profile = FindProfile(pAddress);
  if (!profile)
    return DEFAULT_FEATURES;

  // NOLINTNEXTLINE(hicpp-signed-bitwise)
  return (DEFAULT_FEATURES | profile->uEnabledFeatures) & ~profile->uDisabledFeatures;
}

int Server_IsFeatureEnabled(server_feature_t feature) {
  net_status_t status;
  g_enginefuncs.pNetAPI->Status(&status);
  if (!status.connected || status.remote_address.type != NA_IP)
    return (DEFAULT_FEATURES & feature) != 0;

  return Server_IsFeatureEnabledAt(feature, &status.remote_address);
}

int Server_IsFeatureEnabledAt(server_feature_t feature, const netadr_t* pAddress) {
  return (ResolveFeatures(pAddress) & feature) != 0;
}
