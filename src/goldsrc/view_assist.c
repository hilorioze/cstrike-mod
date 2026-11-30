#include <math.h>
#include <stdbool.h>

#include "globals.h"
#include "goldsrc/abi.h"
#include "goldsrc/view_assist.h"

// how fast the camera springs onto the target: it crosses half of a gap in about 85 ms and settles
// within a quarter second, speeding up and slowing down like a flick of the hand
static const float CAMERA_RESPONSE = 20.0F;

static float AngleDelta(float flTo, float flFrom) {
  return remainderf(flTo - flFrom, 360.0F);
}

void ViewAssist_AnglesTo(const float* vecFrom, const float* vecTo, float* pflAngles) {
  float vecLine[3];
  for (int i = 0; i < 3; i++)
    vecLine[i] = vecTo[i] - vecFrom[i];

  pflAngles[0] = -atan2f(vecLine[2], hypotf(vecLine[0], vecLine[1])) * 180.0F / (float)M_PI;
  pflAngles[1] = atan2f(vecLine[1], vecLine[0]) * 180.0F / (float)M_PI;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
void ViewAssist_Apply(view_follow_t* pFollow, int iTarget, float flFrametime, usercmd_t* pCmd,
                      const float* pflAngles, bool bExact) {
  float vecCamera[3] = {pCmd->viewangles[0], pCmd->viewangles[1], pCmd->viewangles[2]};

  // move the camera as far as the target moved since the last command, so a running target leaves
  // only the gap the camera already had; a new target starts the camera from rest
  if (pFollow->iTarget == iTarget) {
    for (int i = 0; i < 2; i++)
      vecCamera[i] += AngleDelta(pflAngles[i], pFollow->rgflAngles[i]);
  } else {
    pFollow->rgflSpeeds[0] = 0;
    pFollow->rgflSpeeds[1] = 0;
  }

  pFollow->iTarget = iTarget;
  pFollow->rgflAngles[0] = pflAngles[0];
  pFollow->rgflAngles[1] = pflAngles[1];

  // a critically damped spring closes the gap without overshooting it, along the same path at any
  // frame rate
  float flDecay = expf(-CAMERA_RESPONSE * flFrametime);
  for (int i = 0; i < 2; i++) {
    float flOffset = -AngleDelta(pflAngles[i], vecCamera[i]);
    float flSpeed = pFollow->rgflSpeeds[i];
    float flImpulse = flSpeed + (CAMERA_RESPONSE * flOffset);
    vecCamera[i] = pflAngles[i] + ((flOffset + (flImpulse * flFrametime)) * flDecay);
    pFollow->rgflSpeeds[i] = (flSpeed - (CAMERA_RESPONSE * flImpulse * flFrametime)) * flDecay;
  }

  g_enginefuncs.SetViewAngles(vecCamera);

  const float* vecSent = bExact ? pflAngles : vecCamera;

  // movement follows the command yaw, so turn it back to keep walking where the player looked
  float flTurn = AngleDelta(vecSent[1], pCmd->viewangles[1]) * (float)M_PI / 180.0F;
  float flForwardMove = pCmd->forwardmove;
  float flSideMove = pCmd->sidemove;
  pCmd->forwardmove = (flForwardMove * cosf(flTurn)) - (flSideMove * sinf(flTurn));
  pCmd->sidemove = (flForwardMove * sinf(flTurn)) + (flSideMove * cosf(flTurn));

  pCmd->viewangles[0] = vecSent[0];
  pCmd->viewangles[1] = vecSent[1];
}

void ViewAssist_Release(view_follow_t* pFollow) {
  pFollow->iTarget = 0;
}
