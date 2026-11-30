#pragma once

#include <stdbool.h>

#include "goldsrc/abi.h"

typedef enum {
  USE_TARGET_NONE,
  USE_TARGET_HOLD,     // acts while use is held or ignores repeated presses
  USE_TARGET_REPRESS,  // acts on every fresh press
} use_target_t;

// classify the entity the server would use for this player position and aim
use_target_t UseTarget_Find(const clientdata_t* pClient, const float* vecViewAngles);
