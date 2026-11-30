#pragma once

#include "goldsrc/abi.h"

typedef enum {
  FEATURE_MODEL_INDEX = 1U << 0U,
  FEATURE_PLAYER_TRANSPARENCY = 1U << 1U,
  FEATURE_PALLET_TRANSPARENCY = 1U << 2U,
  FEATURE_BUY_AMMO = 1U << 3U,
  FEATURE_AUTO_RELOAD = 1U << 4U,
  FEATURE_AUTO_PISTOL = 1U << 5U,
  FEATURE_HIDE_SERVER = 1U << 6U,
  FEATURE_AUTO_SHOTGUN = 1U << 7U,
  FEATURE_BHOP = 1U << 8U,
  FEATURE_PASSABLE_BRUSH_TRANSPARENCY = 1U << 9U,
  FEATURE_AUTO_USE = 1U << 10U,
  FEATURE_AUTO_FLASHLIGHT = 1U << 11U,
  FEATURE_SCREEN_FADE_TRANSPARENCY = 1U << 12U,
  FEATURE_SMOKE_FIELD_TRANSPARENCY = 1U << 13U,
  FEATURE_USE_ASSIST = 1U << 14U,
  FEATURE_CEASEFIRE = 1U << 15U,
} server_feature_t;

int Server_IsFeatureEnabled(server_feature_t feature);
int Server_IsFeatureEnabledAt(server_feature_t feature, const netadr_t* pAddress);
