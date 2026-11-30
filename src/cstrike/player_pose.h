#pragma once

#include <stdbool.h>

#include "goldsrc/abi.h"

// the box around the hitboxes the server traces, in the drawn frame
typedef struct {
  float vecMins[3];
  float vecMaxs[3];
  float flTime;
} player_pose_t;

// keep the body of a player the renderer has just posed
void PlayerPose_Capture(const entity_state_t* pState);

// the pose of a live enemy drawn in the last frames, or `NULL`
const player_pose_t* PlayerPose_FindEnemy(int iPlayer);

// distance along the line from the eye to where it enters the body widened by the spread margin,
// or a negative value for a miss
float PlayerPose_LineDistance(const player_pose_t* pose, const float* vecEye,
                              const float* vecForward);

// whether the world leaves the line from the eye to the point open
bool PlayerPose_IsInSight(const float* vecEye, const float* vecPoint);
