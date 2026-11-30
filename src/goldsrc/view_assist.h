#pragma once

#include <stdbool.h>

#include "goldsrc/abi.h"

// the target the camera follows, the angles it last had and how fast the camera turns
typedef struct {
  int iTarget;
  float rgflAngles[2];
  float rgflSpeeds[2];
} view_follow_t;

// the pitch and yaw looking from one point at another
void ViewAssist_AnglesTo(const float* vecFrom, const float* vecTo, float* pflAngles);

// carry the camera along with the target, bring it onto the angles and send them in the command,
// right away when exact
void ViewAssist_Apply(view_follow_t* pFollow, int iTarget, float flFrametime, usercmd_t* pCmd,
                      const float* pflAngles, bool bExact);

// leave the target, so the next one starts without its motion
void ViewAssist_Release(view_follow_t* pFollow);
