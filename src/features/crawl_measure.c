#include <math.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "console.h"
#include "cstrike/abi.h"
#include "features/crawl_measure.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "goldsrc/map_solids.h"

// a unit is an inch
static const float METERS_PER_UNIT = 0.0254F;
// spacing of the floor spots the search walks between
static const float GRID_SPACING = 8.0F;
// the deepest drop the search follows
static const float MAX_DROP = 128.0F;
// the deepest the floor under the view is looked for
static const float VIEW_FLOOR_REACH = 8192.0F;
// spacing of the places around the view a ducked hull is tried at
static const int SPOT_STEP = 2;
// how far ahead of a player outside a passage its entrance is looked for
static const float AIM_REACH = 256.0F;
// the most floor spots the passage is searched over
static const int MAX_PASSAGE_SPOTS = 100000;
// spacing of the points along a straight line its floor and a player standing up are tried at,
// fine enough that a walk along it never steps past a ledge's corner
static const float ROUTE_STEP = 1.0F;
// the least a corner's move to where the way touches a wall shortens the way by: the gap the engine
// leaves between a hull and what it runs into
static const float TIGHTEN_LEAST = 1.0F / 32;
// how far the way's points may be off the one beam drawn over them: every beam is a draw the engine
// skips when none of the map it crosses is in sight, so a straight stretch is one beam
static const float BEAM_BEND = 0.5F;
static const float BEAM_LIFE = 15.0F;
static const char BEAM_SPRITE[] = "sprites/laserbeam.spr";

enum {
  DIRECTION_COUNT = 8,
  // halvings of a stretch a place along the way is looked for on, down to a thousandth of it
  HALVINGS = 10,
};

static const int DIRECTIONS[DIRECTION_COUNT][2] = {{1, 0},  {1, 1},   {0, 1},  {-1, 1},
                                                   {-1, 0}, {-1, -1}, {0, -1}, {1, -1}};

// a spot a ducked player stands on, at the origin of the ducked hull
typedef struct {
  vec3_t vecOrigin;
  int iX;
  int iY;
  int iZ;
  bool bStanding;  // the standing hull fits, so a player gets up here
  bool bPassage;   // in the stretch a player can only crouch through
  bool bOpening;   // a spot to stand up on right next to the passage
  int iOpening;    // which way out of the passage the spot is at, for the spots next to it
  bool bExpanded;
  bool bDone;
  int rgiNeighbors[DIRECTION_COUNT];
  float flDistance;
  int iPrevious;
} floor_spot_t;

typedef struct {
  floor_spot_t* pSpots;
  int iCount;
  int iCapacity;
  int* piSlots;
  int iSlotCount;
} floor_graph_t;

typedef struct {
  float flDistance;
  int iSpot;
} queued_spot_t;

typedef struct {
  queued_spot_t* pItems;
  int iCount;
  int iCapacity;
} spot_queue_t;

typedef struct {
  vec3_t* pvecPoints;
  int iCount;
  int iCapacity;
} point_list_t;

// what a crawl ends at
typedef enum {
  CRAWL_END_STAND,  // where a player stands up
  CRAWL_END_WALL,   // the wall at the end of a dead end
  CRAWL_END_DROP,   // the edge of a drop or of a slope too steep to stand on, which they fall down
} crawl_end_t;

// the report's words for it
static const char* const CRAWL_END_SUFFIXES[] = {
    [CRAWL_END_STAND] = "",
    [CRAWL_END_WALL] = " to the dead end",
    [CRAWL_END_DROP] = " to the drop",
};

// the view drawn last: the player's eyes, the free camera, a spectator's
static vec3_t g_vecViewOrigin;
static vec3_t g_vecViewAngles;

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static pmtrace_t Trace(int iHull, const float* vecStart, const float* vecEnd) {
  float rgflStart[3] = {vecStart[0], vecStart[1], vecStart[2]};
  float rgflEnd[3] = {vecEnd[0], vecEnd[1], vecEnd[2]};
  g_enginefuncs.pEventAPI->EV_SetTraceHull(iHull);
  pmtrace_t trace;
  // players don't count: they move away, the map stays
  g_enginefuncs.pEventAPI->EV_PlayerTrace(rgflStart, rgflEnd, PM_STUDIO_IGNORE, -1, &trace);

  return trace;
}

// the trace `PM_UnDuck` makes before it lets a ducked player on the floor stand up
static bool CanStand(const float* vecOrigin) {
  float vecStand[3] = {vecOrigin[0], vecOrigin[1], vecOrigin[2] + DUCK_HULL_RISE};

  return !Trace(PM_HULL_STAND, vecStand, vecStand).startsolid;
}

// moves the ducked hull from a spot to the floor under another place the way player movement does:
// straight, or over a step or a ledge a jump gets onto, then down onto a floor it stands on
static bool Walk(const float* vecFrom, float flX, float flY, float* vecTo) {
  float vecAhead[3] = {flX, flY, vecFrom[2]};
  pmtrace_t trace = Trace(PM_HULL_DUCK, vecFrom, vecAhead);
  if (trace.fraction < 1.0F) {
    // over a step, or onto a ledge with a jump that ducks in the air
    float vecUp[3] = {vecFrom[0], vecFrom[1], vecFrom[2] + JUMP_HEIGHT + DUCK_HULL_RISE};
    trace = Trace(PM_HULL_DUCK, vecFrom, vecUp);
    float vecRaised[3] = {trace.endpos[0], trace.endpos[1], trace.endpos[2]};
    float vecRaisedAhead[3] = {flX, flY, vecRaised[2]};
    trace = Trace(PM_HULL_DUCK, vecRaised, vecRaisedAhead);
    if (trace.fraction < 1.0F)
      return false;
  }

  float vecAbove[3] = {trace.endpos[0], trace.endpos[1], trace.endpos[2]};
  float vecBelow[3] = {flX, flY, vecAbove[2] - STEP_SIZE - MAX_DROP};
  trace = Trace(PM_HULL_DUCK, vecAbove, vecBelow);
  if (trace.startsolid || trace.fraction >= 1.0F || trace.plane.normal[2] < MIN_FLOOR_NORMAL_Z)
    return false;

  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(vecTo, trace.endpos, sizeof(vec3_t));

  return true;
}

static float Distance(const float* vecFrom, const float* vecTo) {
  return sqrtf(powf(vecTo[0] - vecFrom[0], 2) + powf(vecTo[1] - vecFrom[1], 2) +
               powf(vecTo[2] - vecFrom[2], 2));
}

static unsigned int HashCell(int iX, int iY, int iZ) {
  return ((unsigned int)iX * 73856093U) ^ ((unsigned int)iY * 19349663U) ^
         ((unsigned int)iZ * 83492791U);
}

static int* FindSlot(const floor_graph_t* pGraph, int iX, int iY, int iZ) {
  unsigned int unMask = (unsigned int)pGraph->iSlotCount - 1;
  for (unsigned int unSlot = HashCell(iX, iY, iZ) & unMask;; unSlot = (unSlot + 1) & unMask) {
    int* piSlot = &pGraph->piSlots[unSlot];
    if (*piSlot < 0)
      return piSlot;

    const floor_spot_t* pSpot = &pGraph->pSpots[*piSlot];
    if (pSpot->iX == iX && pSpot->iY == iY && pSpot->iZ == iZ)
      return piSlot;
  }
}

static void GrowSlots(floor_graph_t* pGraph) {
  free(pGraph->piSlots);
  pGraph->iSlotCount = pGraph->iSlotCount ? pGraph->iSlotCount * 2 : 1024;
  pGraph->piSlots = malloc(sizeof(int) * (size_t)pGraph->iSlotCount);
  for (int i = 0; i < pGraph->iSlotCount; i++)
    pGraph->piSlots[i] = -1;

  for (int i = 0; i < pGraph->iCount; i++) {
    const floor_spot_t* pSpot = &pGraph->pSpots[i];
    *FindSlot(pGraph, pSpot->iX, pSpot->iY, pSpot->iZ) = i;
  }
}

// the spot at a floor point, added on the first visit; spots in the same grid cell at the same
// height are one
static int AddSpot(floor_graph_t* pGraph, const float* vecOrigin) {
  if (pGraph->iCount * 2 >= pGraph->iSlotCount)
    GrowSlots(pGraph);

  int iX = (int)lroundf(vecOrigin[0] / GRID_SPACING);
  int iY = (int)lroundf(vecOrigin[1] / GRID_SPACING);
  int iZ = (int)lroundf(vecOrigin[2] / GRID_SPACING);
  int* piSlot = FindSlot(pGraph, iX, iY, iZ);
  if (*piSlot >= 0)
    return *piSlot;

  if (pGraph->iCount == pGraph->iCapacity) {
    pGraph->iCapacity = pGraph->iCapacity ? pGraph->iCapacity * 2 : 1024;
    pGraph->pSpots = realloc(pGraph->pSpots, sizeof(floor_spot_t) * (size_t)pGraph->iCapacity);
  }

  // NOLINTNEXTLINE(clang-analyzer-security.ArrayBound)
  floor_spot_t* pSpot = &pGraph->pSpots[pGraph->iCount];
  *pSpot = (floor_spot_t){
      .iX = iX, .iY = iY, .iZ = iZ, .iOpening = -1, .flDistance = INFINITY, .iPrevious = -1};
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(pSpot->vecOrigin, vecOrigin, sizeof(vec3_t));
  pSpot->bStanding = CanStand(vecOrigin);
  *piSlot = pGraph->iCount;

  return pGraph->iCount++;
}

// the spots a ducked player walks to from a spot over the grid around it
static void Expand(floor_graph_t* pGraph, int iSpot) {
  pGraph->pSpots[iSpot].bExpanded = true;
  for (int i = 0; i < DIRECTION_COUNT; i++) {
    const floor_spot_t* pSpot = &pGraph->pSpots[iSpot];
    float flX = (float)(pSpot->iX + DIRECTIONS[i][0]) * GRID_SPACING;
    float flY = (float)(pSpot->iY + DIRECTIONS[i][1]) * GRID_SPACING;
    vec3_t vecNeighbor;
    int iNeighbor =
        Walk(pSpot->vecOrigin, flX, flY, vecNeighbor) ? AddSpot(pGraph, vecNeighbor) : -1;
    pGraph->pSpots[iSpot].rgiNeighbors[i] = iNeighbor;
  }
}

static void Push(spot_queue_t* pQueue, float flDistance, int iSpot) {
  if (pQueue->iCount == pQueue->iCapacity) {
    pQueue->iCapacity = pQueue->iCapacity ? pQueue->iCapacity * 2 : 1024;
    pQueue->pItems = realloc(pQueue->pItems, sizeof(queued_spot_t) * (size_t)pQueue->iCapacity);
  }

  int i = pQueue->iCount++;
  for (; i > 0 && pQueue->pItems[(i - 1) / 2].flDistance > flDistance; i = (i - 1) / 2)
    pQueue->pItems[i] = pQueue->pItems[(i - 1) / 2];

  pQueue->pItems[i] = (queued_spot_t){flDistance, iSpot};
}

static int Pop(spot_queue_t* pQueue) {
  int iSpot = pQueue->pItems[0].iSpot;
  queued_spot_t last = pQueue->pItems[--pQueue->iCount];
  int i = 0;
  for (int iChild = 1; iChild < pQueue->iCount; iChild = (2 * i) + 1) {
    if (iChild + 1 < pQueue->iCount &&
        pQueue->pItems[iChild + 1].flDistance < pQueue->pItems[iChild].flDistance)
      iChild++;

    if (pQueue->pItems[iChild].flDistance >= last.flDistance)
      break;

    pQueue->pItems[i] = pQueue->pItems[iChild];
    i = iChild;
  }

  pQueue->pItems[i] = last;

  return iSpot;
}

static void AddPoint(point_list_t* pList, const float* vecPoint) {
  if (pList->iCount == pList->iCapacity) {
    pList->iCapacity = pList->iCapacity ? pList->iCapacity * 2 : 64;
    pList->pvecPoints = realloc(pList->pvecPoints, sizeof(vec3_t) * (size_t)pList->iCapacity);
  }

  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(pList->pvecPoints[pList->iCount++], vecPoint, sizeof(vec3_t));
}

// the spot at the grid point next to a floor point a ducked player walks to, the nearest of them,
// or -1
static int FindSpotNear(floor_graph_t* pGraph, const float* vecOrigin) {
  float flBaseX = floorf(vecOrigin[0] / GRID_SPACING) * GRID_SPACING;
  float flBaseY = floorf(vecOrigin[1] / GRID_SPACING) * GRID_SPACING;
  vec3_t vecNearest;
  float flNearestDistance = INFINITY;
  for (int iCorner = 0; iCorner < 4; iCorner++) {
    vec3_t vecCorner;
    if (!Walk(vecOrigin, flBaseX + ((float)(iCorner % 2) * GRID_SPACING),
              flBaseY + ((float)(iCorner >= 2) * GRID_SPACING), vecCorner))
      continue;

    float flDistance = Distance(vecOrigin, vecCorner);
    if (flDistance < flNearestDistance) {
      flNearestDistance = flDistance;
      // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
      memcpy(vecNearest, vecCorner, sizeof(vecNearest));
    }
  }

  return flNearestDistance < INFINITY ? AddSpot(pGraph, vecNearest) : -1;
}

// a spot of the passage the player is in, or of the one they look into from outside: the first
// spot ahead they can't stand up on; -1 when there's none
static int FindPassageStart(floor_graph_t* pGraph, const float* vecDucked, const float* vecAim,
                            bool* pbInside) {
  int iSpot = FindSpotNear(pGraph, vecDucked);
  *pbInside = iSpot >= 0 && !pGraph->pSpots[iSpot].bStanding;
  if (*pbInside)
    return iSpot;

  vec3_t vecPoint = {vecDucked[0], vecDucked[1], vecDucked[2]};
  for (int iStep = 1; (float)iStep * GRID_SPACING <= AIM_REACH; iStep++) {
    float flAhead = (float)iStep * GRID_SPACING;
    if (!Walk(vecPoint, vecDucked[0] + (vecAim[0] * flAhead), vecDucked[1] + (vecAim[1] * flAhead),
              vecPoint))
      return -1;

    if (CanStand(vecPoint))
      continue;

    iSpot = FindSpotNear(pGraph, vecPoint);
    if (iSpot >= 0 && !pGraph->pSpots[iSpot].bStanding)
      return iSpot;
  }

  return -1;
}

// every spot of the passage reachable from its entrance through spots a player only crouches on;
// false when it's larger than the search covers
static bool FindPassage(floor_graph_t* pGraph, int iEntrance) {
  int* piQueue = malloc(sizeof(int) * (size_t)MAX_PASSAGE_SPOTS);
  int iQueued = 0;
  pGraph->pSpots[iEntrance].bPassage = true;
  piQueue[iQueued++] = iEntrance;
  for (int iNext = 0; iNext < iQueued; iNext++) {
    Expand(pGraph, piQueue[iNext]);
    for (int i = 0; i < DIRECTION_COUNT; i++) {
      int iNeighbor = pGraph->pSpots[piQueue[iNext]].rgiNeighbors[i];
      if (iNeighbor < 0 || pGraph->pSpots[iNeighbor].bPassage)
        continue;

      if (pGraph->pSpots[iNeighbor].bStanding) {
        pGraph->pSpots[iNeighbor].bOpening = true;

        continue;
      }

      if (iQueued == MAX_PASSAGE_SPOTS) {
        free(piQueue);

        return false;
      }

      pGraph->pSpots[iNeighbor].bPassage = true;
      piQueue[iQueued++] = iNeighbor;
    }
  }

  free(piQueue);

  return true;
}

// the spot a group of joined spots goes by, which joining two groups makes one of theirs
static int FindRoot(int* piRoots, int iSpot) {
  while (piRoots[iSpot] != iSpot) {
    piRoots[iSpot] = piRoots[piRoots[iSpot]];
    iSpot = piRoots[iSpot];
  }

  return iSpot;
}

// tells the ways out of the passage apart: spots to stand up on next to it that a player walks or
// drops between, one way or the other, are one, as a drop below the edge of a passage on a ledge
// doesn't make another way out; returns how many there are
static int GroupOpenings(floor_graph_t* pGraph) {
  // the spots a step out of one of them adds aren't next to the passage
  int iSpots = pGraph->iCount;
  int* piRoots = malloc(sizeof(int) * (size_t)iSpots);
  for (int iSpot = 0; iSpot < iSpots; iSpot++) {
    piRoots[iSpot] = iSpot;
    if (pGraph->pSpots[iSpot].bOpening && !pGraph->pSpots[iSpot].bExpanded)
      Expand(pGraph, iSpot);
  }

  for (int iSpot = 0; iSpot < iSpots; iSpot++) {
    for (int i = 0; i < DIRECTION_COUNT && pGraph->pSpots[iSpot].bOpening; i++) {
      int iNeighbor = pGraph->pSpots[iSpot].rgiNeighbors[i];
      if (iNeighbor >= 0 && pGraph->pSpots[iNeighbor].bOpening)
        piRoots[FindRoot(piRoots, iSpot)] = FindRoot(piRoots, iNeighbor);
    }
  }

  int iOpenings = 0;
  for (int iSpot = 0; iSpot < iSpots; iSpot++) {
    if (!pGraph->pSpots[iSpot].bOpening)
      continue;

    floor_spot_t* pRoot = &pGraph->pSpots[FindRoot(piRoots, iSpot)];
    if (pRoot->iOpening < 0)
      pRoot->iOpening = iOpenings++;

    pGraph->pSpots[iSpot].iOpening = pRoot->iOpening;
  }

  free(piRoots);

  return iOpenings;
}

// the way out the measurement starts from: the one nearest a player standing outside, or the one
// behind a player inside
static int ChooseStartOpening(const floor_graph_t* pGraph, const float* vecDucked,
                              const float* vecAim, bool bInside) {
  int iStartOpening = -1;
  float flBestScore = INFINITY;
  for (int iSpot = 0; iSpot < pGraph->iCount; iSpot++) {
    const floor_spot_t* pSpot = &pGraph->pSpots[iSpot];
    if (!pSpot->bOpening)
      continue;

    float flScore = bInside ? ((pSpot->vecOrigin[0] - vecDucked[0]) * vecAim[0]) +
                                  ((pSpot->vecOrigin[1] - vecDucked[1]) * vecAim[1])
                            : Distance(pSpot->vecOrigin, vecDucked);
    if (flScore < flBestScore) {
      flBestScore = flScore;
      iStartOpening = pSpot->iOpening;
    }
  }

  return iStartOpening;
}

// the steps found into each spot, chained through the step numbers: spot times directions plus
// direction
typedef struct {
  int* piFirst;
  int* piNext;
} back_steps_t;

// the steps leading into each spot, so the search also goes back along them: a drop out of the
// passage is a way into it as well, and the length is the same either way
static back_steps_t FindBackSteps(const floor_graph_t* pGraph) {
  back_steps_t steps = {malloc(sizeof(int) * (size_t)pGraph->iCount),
                        malloc(sizeof(int) * (size_t)pGraph->iCount * DIRECTION_COUNT)};
  for (int iSpot = 0; iSpot < pGraph->iCount; iSpot++)
    steps.piFirst[iSpot] = -1;

  for (int iSpot = 0; iSpot < pGraph->iCount; iSpot++) {
    if (!pGraph->pSpots[iSpot].bExpanded)
      continue;

    for (int i = 0; i < DIRECTION_COUNT; i++) {
      int iNeighbor = pGraph->pSpots[iSpot].rgiNeighbors[i];
      if (iNeighbor < 0)
        continue;

      int iStep = (iSpot * DIRECTION_COUNT) + i;
      steps.piNext[iStep] = steps.piFirst[iNeighbor];
      steps.piFirst[iNeighbor] = iStep;
    }
  }

  return steps;
}

// a step of the search from a spot to the one next to it
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void Relax(floor_graph_t* pGraph, spot_queue_t* pQueue, int iSpot, int iNeighbor,
                  int iStartOpening) {
  const floor_spot_t* pSpot = &pGraph->pSpots[iSpot];
  floor_spot_t* pNeighbor = &pGraph->pSpots[iNeighbor];
  // another way out is reached from inside the passage
  if (!pNeighbor->bPassage &&
      (!pSpot->bPassage || !pNeighbor->bOpening || pNeighbor->iOpening == iStartOpening))
    return;

  float flDistance = pSpot->flDistance + Distance(pSpot->vecOrigin, pNeighbor->vecOrigin);
  if (flDistance < pNeighbor->flDistance) {
    pNeighbor->flDistance = flDistance;
    pNeighbor->iPrevious = iSpot;
    Push(pQueue, flDistance, iNeighbor);
  }
}

// the shortest way through the passage from one way out of it to another; returns the spot it
// ends on, or -1
static int FindShortestWay(floor_graph_t* pGraph, int iStartOpening) {
  back_steps_t steps = FindBackSteps(pGraph);
  spot_queue_t queue = {0};
  for (int iSpot = 0; iSpot < pGraph->iCount; iSpot++) {
    if (pGraph->pSpots[iSpot].iOpening == iStartOpening) {
      pGraph->pSpots[iSpot].flDistance = 0;
      Push(&queue, 0, iSpot);
    }
  }

  int iExit = -1;
  while (queue.iCount > 0 && iExit < 0) {
    int iSpot = Pop(&queue);
    floor_spot_t* pSpot = &pGraph->pSpots[iSpot];
    if (pSpot->bDone)
      continue;

    pSpot->bDone = true;
    if (pSpot->bOpening && pSpot->iOpening != iStartOpening) {
      iExit = iSpot;

      continue;
    }

    for (int i = 0; i < DIRECTION_COUNT; i++) {
      if (pSpot->rgiNeighbors[i] >= 0)
        Relax(pGraph, &queue, iSpot, pSpot->rgiNeighbors[i], iStartOpening);
    }

    for (int iStep = steps.piFirst[iSpot]; iStep >= 0; iStep = steps.piNext[iStep])
      Relax(pGraph, &queue, iSpot, iStep / DIRECTION_COUNT, iStartOpening);
  }

  free(queue.pItems);
  free(steps.piFirst);
  free(steps.piNext);

  return iExit;
}

// the passage spot the search from a way out reached last
static int FindFarthestSpot(const floor_graph_t* pGraph) {
  int iFarthest = -1;
  for (int iSpot = 0; iSpot < pGraph->iCount; iSpot++) {
    const floor_spot_t* pSpot = &pGraph->pSpots[iSpot];
    if (pSpot->bPassage && pSpot->bDone &&
        (iFarthest < 0 || pSpot->flDistance > pGraph->pSpots[iFarthest].flDistance))
      iFarthest = iSpot;
  }

  return iFarthest;
}

// whether a ducked player walks straight from one spot to the other over a floor never more than a
// step above or below the straight line between them, nor than a step off the floor right before
// it: the floor under the way is looked for no further above it, so a line over a ledge or a block
// a jump gets onto would go through it, and a line past a ledge's edge would cut its corner or not
// depending on how far the way runs on
static bool CanWalkStraight(const float* vecFrom, const float* vecTo) {
  int iSteps = (int)ceilf(Distance(vecFrom, vecTo) / ROUTE_STEP);
  vec3_t vecSpot;
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(vecSpot, vecFrom, sizeof(vecSpot));
  for (int i = 1; i <= iSteps; i++) {
    float flFraction = (float)i / (float)iSteps;
    float flBefore = vecSpot[2];
    if (!Walk(vecSpot, vecFrom[0] + ((vecTo[0] - vecFrom[0]) * flFraction),
              vecFrom[1] + ((vecTo[1] - vecFrom[1]) * flFraction), vecSpot))
      return false;

    if (fabsf(vecSpot[2] - flBefore) > STEP_SIZE)
      return false;

    if (fabsf(vecSpot[2] - (vecFrom[2] + ((vecTo[2] - vecFrom[2]) * flFraction))) > STEP_SIZE)
      return false;
  }

  return true;
}

// the floor under a point of the way, which runs straight between corners over steps and slopes,
// and over the floor below past a ledge's edge; false when there's none a drop's reach below, and
// the point itself stands for it
static bool FindFloor(const float* vecPoint, float* vecFloor) {
  // out of the edge of a step the way cuts through, as a player steps up onto it
  float vecStart[3] = {vecPoint[0], vecPoint[1], vecPoint[2]};
  float flHighest = vecPoint[2] + STEP_SIZE;
  while (vecStart[2] < flHighest && Trace(PM_HULL_DUCK, vecStart, vecStart).startsolid)
    vecStart[2] += 1.0F;

  // from a step's height above, or less under a low ceiling
  float vecAbove[3] = {vecPoint[0], vecPoint[1], vecPoint[2] + STEP_SIZE};
  pmtrace_t trace = Trace(PM_HULL_DUCK, vecStart, vecAbove);
  float vecBelow[3] = {vecPoint[0], vecPoint[1], vecPoint[2] - STEP_SIZE - MAX_DROP};
  trace = Trace(PM_HULL_DUCK, trace.endpos, vecBelow);
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(vecFloor, trace.fraction < 1.0F ? trace.endpos : vecPoint, sizeof(vec3_t));

  return trace.fraction < 1.0F;
}

// the way through floor points pulled taut: each corner is the furthest point still reached
// straight; returns how many corners there are
static int PullTaut(const vec3_t* pvecPoints, int iPoints, vec3_t* pvecCorners) {
  int iCorners = 0;
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(pvecCorners[iCorners++], pvecPoints[0], sizeof(vec3_t));
  for (int i = 0; i < iPoints - 1;) {
    int iFurthest = i + 1;
    while (iFurthest + 1 < iPoints && CanWalkStraight(pvecPoints[i], pvecPoints[iFurthest + 1]))
      iFurthest++;

    // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
    memcpy(pvecCorners[iCorners++], pvecPoints[iFurthest], sizeof(vec3_t));
    i = iFurthest;
  }

  return iCorners;
}

// the point a fraction of the way from one point to another
static void Interpolate(const float* vecFrom, const float* vecTo, float flFraction,
                        float* vecPoint) {
  for (int iAxis = 0; iAxis < 3; iAxis++)
    vecPoint[iAxis] = vecFrom[iAxis] + ((vecTo[iAxis] - vecFrom[iAxis]) * flFraction);
}

// the furthest point from a corner toward another point of the way that a ducked player walks
// straight to from the way's point before the corner, or on from to the point after it; as a
// fraction of the way between the two
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static float FindFurthestStraight(const float* vecCorner, const float* vecToward,
                                  const float* vecOther, bool bOtherBefore) {
  float flReached = 0;
  float flBlocked = 1;
  for (int i = 0; i < HALVINGS; i++) {
    float flFraction = (flReached + flBlocked) / 2;
    vec3_t vecPoint;
    Interpolate(vecCorner, vecToward, flFraction, vecPoint);
    if (bOtherBefore ? CanWalkStraight(vecOther, vecPoint) : CanWalkStraight(vecPoint, vecOther))
      flReached = flFraction;
    else
      flBlocked = flFraction;
  }

  return flReached;
}

// where the way turning at a corner touches what it turns around: the walks straight past the
// corner from the points before and after it graze it there, so it's where they cross; on the
// floor there, or nearer the corner where the way still walks straight
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void FindContact(const float* vecBefore, const float* vecCorner, const float* vecAfter,
                        float* vecContact) {
  vec3_t vecPast;
  Interpolate(vecCorner, vecAfter, FindFurthestStraight(vecCorner, vecAfter, vecBefore, true),
              vecPast);
  vec3_t vecBack;
  Interpolate(vecCorner, vecBefore, FindFurthestStraight(vecCorner, vecBefore, vecAfter, false),
              vecBack);
  float vecIn[2] = {vecPast[0] - vecBefore[0], vecPast[1] - vecBefore[1]};
  float vecOut[2] = {vecAfter[0] - vecBack[0], vecAfter[1] - vecBack[1]};
  float flCross = (vecIn[0] * vecOut[1]) - (vecIn[1] * vecOut[0]);
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(vecContact, vecCorner, sizeof(vec3_t));
  // the walks run alongside each other
  if (flCross == 0)
    return;

  float flIn =
      (((vecBack[0] - vecBefore[0]) * vecOut[1]) - ((vecBack[1] - vecBefore[1]) * vecOut[0])) /
      flCross;
  float vecCrossing[3] = {vecBefore[0] + (vecIn[0] * flIn), vecBefore[1] + (vecIn[1] * flIn),
                          vecCorner[2]};
  vec3_t vecFloor;
  FindFloor(vecCrossing, vecFloor);
  // the crossing itself touches the walls, which a trace counts as running into them
  float flNear = 0;
  float flFar = 1;
  for (int i = 0; i < HALVINGS; i++) {
    float flFraction = (flNear + flFar) / 2;
    vec3_t vecPoint;
    Interpolate(vecCorner, vecFloor, flFraction, vecPoint);
    if (CanWalkStraight(vecBefore, vecPoint) && CanWalkStraight(vecPoint, vecAfter))
      flNear = flFraction;
    else
      flFar = flFraction;
  }

  Interpolate(vecCorner, vecFloor, flNear, vecContact);
}

// the way's corners moved to where it touches what it turns around, and the ones it goes straight
// on past left out, until it gets no shorter: the grid spots the corners start at are up to half
// the grid's spacing off the walls; returns how many corners are left
static int TightenWay(vec3_t* pvecCorners, int iCorners) {
  bool bShortened = true;
  while (bShortened) {
    bShortened = false;
    for (int i = 1; i < iCorners - 1; i++) {
      const float* vecBefore = pvecCorners[i - 1];
      const float* vecAfter = pvecCorners[i + 1];
      if (CanWalkStraight(vecBefore, vecAfter)) {
        // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
        memmove(pvecCorners[i], pvecCorners[i + 1], sizeof(vec3_t) * (size_t)(iCorners - i - 1));
        iCorners--;
        i--;
        bShortened = true;
        continue;
      }

      // a drop or a climb the way bends at
      if (!CanWalkStraight(vecBefore, pvecCorners[i]) || !CanWalkStraight(pvecCorners[i], vecAfter))
        continue;

      vec3_t vecContact;
      FindContact(vecBefore, pvecCorners[i], vecAfter, vecContact);
      float flShortening = Distance(vecBefore, pvecCorners[i]) +
                           Distance(pvecCorners[i], vecAfter) - Distance(vecBefore, vecContact) -
                           Distance(vecContact, vecAfter);
      if (flShortening < TIGHTEN_LEAST)
        continue;

      // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
      memcpy(pvecCorners[i], vecContact, sizeof(vec3_t));
      bShortened = true;
    }
  }

  return iCorners;
}

// the corners of the way with a bend where a player drops or jumps between neighbouring spots: they
// drop off a ledge after going over it and go onto one after rising to it, so the way never cuts
// through the ledge
static int AddBends(const vec3_t* pvecCorners, int iCorners, vec3_t* pvecBent) {
  int iBent = 0;
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(pvecBent[iBent++], pvecCorners[0], sizeof(vec3_t));
  for (int iCorner = 1; iCorner < iCorners; iCorner++) {
    const float* vecFrom = pvecCorners[iCorner - 1];
    const float* vecTo = pvecCorners[iCorner];
    // a ramp or stairs are walked straight up or down
    if (fabsf(vecTo[2] - vecFrom[2]) > STEP_SIZE && !CanWalkStraight(vecFrom, vecTo)) {
      const float* vecAcross = vecTo[2] < vecFrom[2] ? vecTo : vecFrom;
      pvecBent[iBent][0] = vecAcross[0];
      pvecBent[iBent][1] = vecAcross[1];
      pvecBent[iBent++][2] = fmaxf(vecFrom[2], vecTo[2]);
    }

    // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
    memcpy(pvecBent[iBent++], vecTo, sizeof(vec3_t));
  }

  return iBent;
}

// whether two points are one straight above the other
static bool AreStacked(const float* vecPoint, const float* vecOther) {
  return vecPoint[0] == vecOther[0] && vecPoint[1] == vecOther[1];
}

// the nearest point of the way before or after one that isn't straight above or below it, or the
// point itself when there's none
static const float* FindElsewhere(const vec3_t* pvecPoints, int iPoints, int iPoint, int iStep) {
  for (int i = iPoint + iStep; i >= 0 && i < iPoints; i += iStep) {
    if (!AreStacked(pvecPoints[i], pvecPoints[iPoint]))
      return pvecPoints[i];
  }

  // NOLINTNEXTLINE(clang-analyzer-security.ArrayBound)
  return pvecPoints[iPoint];
}

// a beam between points of the crawl, which are ducked hull origins: in the middle of the ducked
// player, whose model's feet are on the floor below it and its pelvis about level with it
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void DrawBeam(int iModel, float* vecFrom, float* vecTo) {
  // a beam made with a life is dropped unless the view sees where it lies, which would leave out
  // the parts of the crawl out of sight from where it's measured; with none it is kept, and gets
  // its life afterwards
  BEAM* pBeam = g_enginefuncs.pEfxAPI->R_BeamPoints(vecFrom, vecTo, iModel, 0, 1.0F, 0, 255, 0, 0,
                                                    0, 0, 255, 0);
  // every beam the engine has is in use
  if (!pBeam)
    return;

  pBeam->flags = (int)((unsigned int)pBeam->flags & ~FBEAM_FOREVER);
  pBeam->die = g_enginefuncs.GetClientTime() + BEAM_LIFE;
}

// the point a distance along a line of points
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void FindPointAt(const vec3_t* pvecPoints, int iPoints, float flAlong, float* vecPoint) {
  int iPoint = 1;
  for (; iPoint < iPoints - 1; iPoint++) {
    float flSegment = Distance(pvecPoints[iPoint - 1], pvecPoints[iPoint]);
    if (flAlong <= flSegment)
      break;

    flAlong -= flSegment;
  }

  const float* vecFrom = pvecPoints[iPoint - 1];
  const float* vecTo = pvecPoints[iPoint];
  float flFraction = flAlong / Distance(vecFrom, vecTo);
  for (int iAxis = 0; iAxis < 3; iAxis++)
    vecPoint[iAxis] = vecFrom[iAxis] + ((vecTo[iAxis] - vecFrom[iAxis]) * flFraction);
}

static float MeasureLine(const vec3_t* pvecPoints, int iPoints) {
  float flLength = 0;
  for (int i = 1; i < iPoints; i++)
    flLength += Distance(pvecPoints[i - 1], pvecPoints[i]);

  return flLength;
}

// whether a player stands up on the floor under a point a distance along a line of points
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static bool CanStandAlong(const vec3_t* pvecPoints, int iPoints, float flAlong) {
  vec3_t vecPoint;
  FindPointAt(pvecPoints, iPoints, flAlong, vecPoint);
  vec3_t vecFloor;
  FindFloor(vecPoint, vecFloor);

  return CanStand(vecFloor);
}

// the first distance along a line of points past another where a player stands up, or where they
// can't, looked for at a point every `ROUTE_STEP` and then between the last two; negative when
// there's none
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static float FindStand(const vec3_t* pvecPoints, int iPoints, float flFrom, bool bStanding) {
  float flLength = MeasureLine(pvecPoints, iPoints);
  int iSteps = (int)ceilf((flLength - flFrom) / ROUTE_STEP);
  for (int i = 1; i <= iSteps; i++) {
    float flAlong = fminf(flFrom + ((float)i * ROUTE_STEP), flLength);
    // the last point itself, a spot on the floor the line ends at, which the distances summed along
    // it miss by a rounding
    // NOLINTNEXTLINE(clang-analyzer-security.ArrayBound)
    bool bStands = i == iSteps ? CanStand(pvecPoints[iPoints - 1])
                               : CanStandAlong(pvecPoints, iPoints, flAlong);
    if (bStands != bStanding)
      continue;

    float flBefore = flFrom + ((float)(i - 1) * ROUTE_STEP);
    for (int iHalving = 0; iHalving < HALVINGS; iHalving++) {
      float flMiddle = (flBefore + flAlong) / 2;
      if (CanStandAlong(pvecPoints, iPoints, flMiddle) == bStanding)
        flAlong = flMiddle;
      else
        flBefore = flMiddle;
    }

    return flAlong;
  }

  return -1;
}

// whether a ducked player walks on from a floor to a place and still can't stand up there, with
// the floor there
static bool CrawlsOn(const float* vecFrom, float flX, float flY, float* vecFloor) {
  return Walk(vecFrom, flX, flY, vecFloor) && !CanStand(vecFloor);
}

// what stops a ducked player on a floor crawling on to a place they don't walk to from the floor
// before it: a wall or a step too high in the way, or a slope too steep to stand on rising ahead
// right under them, which pushes them back the same; or else the floor drops away and they fall or
// slide down
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static crawl_end_t FindStop(const float* vecBefore, const float* vecOn, const float* vecAhead,
                            const float* vecOut) {
  if (Trace(PM_HULL_DUCK, vecBefore, vecAhead).fraction < 1.0F)
    return CRAWL_END_WALL;

  float vecBelow[3] = {vecAhead[0], vecAhead[1], vecAhead[2] - STEP_SIZE - MAX_DROP};
  pmtrace_t trace = Trace(PM_HULL_DUCK, vecAhead, vecBelow);
  bool bRises = trace.fraction < 1.0F && trace.endpos[2] >= vecOn[2] - GROUND_REACH &&
                (trace.plane.normal[0] * vecOut[0]) + (trace.plane.normal[1] * vecOut[1]) < 0;

  return bRises ? CRAWL_END_WALL : CRAWL_END_DROP;
}

// where a ducked player crawling straight on from a point stops crawling, and at what: where they
// stand up, or on the floor they reach when a wall stops them or it ends at a drop or a slope too
// steep to stand on, one of which the map's floors always end at; looked for at a point every
// `ROUTE_STEP` and then between the last two; lists the floor they go over: the point, the floor
// every grid spacing as the way's spots are, and where they stop
static crawl_end_t FindStandOut(const float* vecFrom, const float* vecOut, point_list_t* pFloors) {
  AddPoint(pFloors, vecFrom);
  vec3_t vecEnd;
  FindFloor(vecFrom, vecEnd);
  int iStep = 1;
  vec3_t vecFloor;
  while (CrawlsOn(vecEnd, vecFrom[0] + (vecOut[0] * (float)iStep * ROUTE_STEP),
                  vecFrom[1] + (vecOut[1] * (float)iStep * ROUTE_STEP), vecFloor)) {
    // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
    memcpy(vecEnd, vecFloor, sizeof(vec3_t));
    if (fmodf((float)iStep * ROUTE_STEP, GRID_SPACING) == 0)
      AddPoint(pFloors, vecEnd);

    iStep++;
  }

  vec3_t vecBefore;
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(vecBefore, vecEnd, sizeof(vec3_t));
  float flReached = (float)(iStep - 1) * ROUTE_STEP;
  float flChanged = (float)iStep * ROUTE_STEP;
  for (int iHalving = 0; iHalving < HALVINGS; iHalving++) {
    float flMiddle = (flReached + flChanged) / 2;
    if (CrawlsOn(vecBefore, vecFrom[0] + (vecOut[0] * flMiddle),
                 vecFrom[1] + (vecOut[1] * flMiddle), vecFloor)) {
      flReached = flMiddle;
      // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
      memcpy(vecEnd, vecFloor, sizeof(vec3_t));
    } else {
      flChanged = flMiddle;
    }
  }

  float vecChanged[3] = {vecFrom[0] + (vecOut[0] * flChanged), vecFrom[1] + (vecOut[1] * flChanged),
                         vecBefore[2]};
  crawl_end_t end = CRAWL_END_STAND;
  if (Walk(vecBefore, vecChanged[0], vecChanged[1], vecFloor)) {
    // still over a ledge they drop off, or on the one they step up onto, as the way bends at them
    vecEnd[0] = vecFloor[0];
    vecEnd[1] = vecFloor[1];
    vecEnd[2] = fmaxf(vecEnd[2], vecFloor[2]);
  } else {
    end = FindStop(vecBefore, vecEnd, vecChanged, vecOut);
  }

  AddPoint(pFloors, vecEnd);

  return end;
}

// the way's direction across the map out of the passage at one of its points: away from the point
// elsewhere next to it further in, or toward the one further out where the way ends
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static void FindOutward(const vec3_t* pvecPoints, int iPoints, int iPoint, int iInward,
                        float* vecOut) {
  const float* vecFrom = FindElsewhere(pvecPoints, iPoints, iPoint, iInward);
  // NOLINTNEXTLINE(clang-analyzer-security.ArrayBound)
  const float* vecTo = pvecPoints[iPoint];
  if (vecFrom == vecTo)
    vecTo = FindElsewhere(pvecPoints, iPoints, iPoint, -iInward);

  float flLength = hypotf(vecTo[0] - vecFrom[0], vecTo[1] - vecFrom[1]);
  vecOut[0] = (vecTo[0] - vecFrom[0]) / flLength;
  vecOut[1] = (vecTo[1] - vecFrom[1]) / flLength;
}

// the crawl on straight past the end of a way into a passage with one way out, pulled taut and bent
// as the way is, added after the way's end up to where it stops; returns what it stops at
static crawl_end_t AddCrawlOut(const vec3_t* pvecWay, int iWay, point_list_t* pCrawl) {
  float vecEndOut[2];
  FindOutward(pvecWay, iWay, iWay - 1, -1, vecEndOut);
  point_list_t floors = {0};
  crawl_end_t end = FindStandOut(pvecWay[iWay - 1], vecEndOut, &floors);
  vec3_t* pvecCorners = malloc(sizeof(vec3_t) * (size_t)floors.iCount);
  int iCorners = PullTaut(floors.pvecPoints, floors.iCount, pvecCorners);
  vec3_t* pvecBent = malloc(sizeof(vec3_t) * (size_t)(2 * iCorners));
  int iBent = AddBends(pvecCorners, iCorners, pvecBent);
  for (int i = 1; i < iBent; i++)
    AddPoint(pCrawl, pvecBent[i]);

  free(pvecBent);
  free(pvecCorners);
  free(floors.pvecPoints);

  return end;
}

// the crawl along the way, from where a player can no longer stand up to where they stand up
// again, or on straight past the way's end to where they do, a wall stops them at a dead end or
// they fall down a drop; returns how many points it has, none when the way never goes under a
// ceiling too low to stand
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static int FindCrawl(const vec3_t* pvecWay, int iWay, vec3_t** ppvecCrawl, crawl_end_t* pEnd) {
  float flStart = FindStand(pvecWay, iWay, 0, false);
  if (flStart < 0)
    return 0;

  // negative when the way ends under the ceiling
  float flEnd = FindStand(pvecWay, iWay, flStart, true);
  point_list_t crawl = {0};
  vec3_t vecPoint;
  FindPointAt(pvecWay, iWay, flStart, vecPoint);
  AddPoint(&crawl, vecPoint);
  float flAlong = 0;
  for (int i = 1; i < iWay; i++) {
    flAlong += Distance(pvecWay[i - 1], pvecWay[i]);
    if (flAlong > flStart && (flEnd < 0 || flAlong < flEnd))
      AddPoint(&crawl, pvecWay[i]);
  }

  *pEnd = CRAWL_END_STAND;
  if (flEnd >= 0) {
    FindPointAt(pvecWay, iWay, flEnd, vecPoint);
    AddPoint(&crawl, vecPoint);
  } else {
    // the way ends at the spot furthest into a passage with one way out: straight on past it is its
    // wall, a drop out of it, or the way out on the other side of something low a player crawls
    // under from all around
    *pEnd = AddCrawlOut(pvecWay, iWay, &crawl);
  }

  *ppvecCrawl = crawl.pvecPoints;

  return crawl.iCount;
}

// how far a point is off the straight stretch between two others, which a way turning back along
// itself goes past the end of
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static float StretchDistance(const float* vecFrom, const float* vecTo, const float* vecPoint) {
  float vecLine[3] = {vecTo[0] - vecFrom[0], vecTo[1] - vecFrom[1], vecTo[2] - vecFrom[2]};
  float vecOff[3] = {vecPoint[0] - vecFrom[0], vecPoint[1] - vecFrom[1], vecPoint[2] - vecFrom[2]};
  float flAlong =
      ((vecLine[0] * vecOff[0]) + (vecLine[1] * vecOff[1]) + (vecLine[2] * vecOff[2])) /
      ((vecLine[0] * vecLine[0]) + (vecLine[1] * vecLine[1]) + (vecLine[2] * vecLine[2]));
  vec3_t vecNearest;
  Interpolate(vecFrom, vecTo, fminf(fmaxf(flAlong, 0), 1), vecNearest);

  return Distance(vecNearest, vecPoint);
}

// the crawl drawn, a beam per straight stretch
static void DrawCrawl(vec3_t* pvecCrawl, int iCrawl) {
  int iModel = 0;
  g_enginefuncs.CL_LoadModel(BEAM_SPRITE, &iModel);
  for (int iFrom = 0; iFrom < iCrawl - 1;) {
    // the furthest point the beam reaches with every point it passes close to it
    int iTo = iFrom + 1;
    for (bool bStraight = true; bStraight && iTo + 1 < iCrawl;) {
      for (int i = iFrom + 1; i <= iTo && bStraight; i++)
        bStraight =
            StretchDistance(pvecCrawl[iFrom], pvecCrawl[iTo + 1], pvecCrawl[i]) <= BEAM_BEND;
      if (bStraight)
        iTo++;
    }

    DrawBeam(iModel, pvecCrawl[iFrom], pvecCrawl[iTo]);
    iFrom = iTo;
  }
}

static void Print(const char* pszMessage) {
  g_enginefuncs.pfnConsolePrint(pszMessage);
}

// where a ducked player stands on the floor under the view; false when there's no floor
static bool FindSpotBelow(const float* vecView, float* vecDucked) {
  // the ducked hull nearest the view that fits around it: the view is a ducked player's eyes, which
  // the walk bobs up and down, or a free camera anywhere in the hull, down to the floor and by a
  // wall
  float vecStart[3] = {0, 0, 0};
  float flNearest = INFINITY;
  int iSide = (int)HULL_HALF_WIDTH;
  int iBelow = (int)(DUCK_VIEW_HEIGHT + DUCK_HULL_RISE);
  int iAbove = (int)DUCK_HULL_RISE;
  for (int iX = -iSide; iX <= iSide; iX += SPOT_STEP) {
    for (int iY = -iSide; iY <= iSide; iY += SPOT_STEP) {
      for (int iZ = -iBelow; iZ <= iAbove; iZ += SPOT_STEP) {
        float vecSpot[3] = {vecView[0] + (float)iX, vecView[1] + (float)iY, vecView[2] + (float)iZ};
        float flDistance = Distance(vecView, vecSpot);
        if (flDistance < flNearest && !Trace(PM_HULL_DUCK, vecSpot, vecSpot).startsolid) {
          flNearest = flDistance;
          // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
          memcpy(vecStart, vecSpot, sizeof(vecStart));
        }
      }
    }
  }

  if (flNearest == INFINITY)
    return false;

  // the player's hull, since clip brushes hold players but not the view
  float vecBelow[3] = {vecStart[0], vecStart[1], vecStart[2] - VIEW_FLOOR_REACH};
  pmtrace_t trace = Trace(PM_HULL_DUCK, vecStart, vecBelow);
  if (trace.fraction >= 1.0F)
    return false;

  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(vecDucked, trace.endpos, sizeof(vec3_t));

  return true;
}

// where the measurement looks from: the floor under the view
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters)
static bool FindViewpoint(float* vecDucked, float* vecAngles) {
  if (!FindSpotBelow(g_vecViewOrigin, vecDucked)) {
    Print("crawl_measure: no floor to crouch on below\n");

    return false;
  }

  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(vecAngles, g_vecViewAngles, sizeof(vec3_t));

  return true;
}

// measures the passage the view is in or looks into from the map: the shortest way a player
// crouches along through it, from where they can no longer stand to where they can stand up again,
// to where the wall at the end of a dead end stops them, or to the edge of a drop they fall down
static void Measure(void) {
  vec3_t vecDucked;
  vec3_t vecAngles;
  if (!FindViewpoint(vecDucked, vecAngles))
    return;

  float flYaw = vecAngles[1] * (float)M_PI / 180.0F;
  float vecAim[2] = {cosf(flYaw), sinf(flYaw)};

  floor_graph_t graph = {0};
  bool bInside = false;
  int iStart = FindPassageStart(&graph, vecDucked, vecAim, &bInside);
  int iEnd = -1;
  if (iStart < 0) {
    Print("crawl_measure: no passage to crouch through here or ahead\n");
  } else if (!FindPassage(&graph, iStart)) {
    Print("crawl_measure: the passage is larger than the search covers\n");
  } else {
    int iOpenings = GroupOpenings(&graph);
    int iStartOpening = ChooseStartOpening(&graph, vecDucked, vecAim, bInside);
    if (iStartOpening < 0)
      Print("crawl_measure: the passage has no way in to stand on\n");
    else
      iEnd = FindShortestWay(&graph, iStartOpening);

    // with one way out the search went over the whole passage
    if (iOpenings == 1)
      iEnd = FindFarthestSpot(&graph);

    if (iStartOpening >= 0 && iEnd < 0)
      Print("crawl_measure: no way through the passage from its entrance\n");
  }

  if (iEnd >= 0) {
    int iWayCount = 0;
    for (int iSpot = iEnd; iSpot >= 0; iSpot = graph.pSpots[iSpot].iPrevious)
      iWayCount++;

    vec3_t* pvecSpots = malloc(sizeof(vec3_t) * (size_t)iWayCount);
    int i = iWayCount;
    for (int iSpot = iEnd; iSpot >= 0; iSpot = graph.pSpots[iSpot].iPrevious) {
      // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
      memcpy(pvecSpots[--i], graph.pSpots[iSpot].vecOrigin, sizeof(vec3_t));
    }

    vec3_t* pvecCorners = malloc(sizeof(vec3_t) * (size_t)iWayCount);
    int iCorners = PullTaut(pvecSpots, iWayCount, pvecCorners);
    iCorners = TightenWay(pvecCorners, iCorners);
    vec3_t* pvecBent = malloc(sizeof(vec3_t) * (size_t)(2 * iCorners));
    int iBent = AddBends(pvecCorners, iCorners, pvecBent);
    vec3_t* pvecCrawl = NULL;
    crawl_end_t end = CRAWL_END_STAND;
    int iCrawl = FindCrawl(pvecBent, iBent, &pvecCrawl, &end);
    if (iCrawl == 0) {
      Print("crawl_measure: the way found never goes under a ceiling too low to stand\n");
    } else {
      DrawCrawl(pvecCrawl, iCrawl);
      float flLength = MeasureLine(pvecCrawl, iCrawl);
      char szReport[64];
      // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
      (void)snprintf(szReport, sizeof(szReport), "crawl: %.0f units (%.2f m)%s\n", flLength,
                     flLength * METERS_PER_UNIT, CRAWL_END_SUFFIXES[end]);
      Print(szReport);
    }

    free(pvecCrawl);
    free(pvecBent);
    free(pvecCorners);
    free(pvecSpots);
  }

  free(graph.pSpots);
  free(graph.piSlots);
}

// against the map as it spawned, so what the server sends where the player is doesn't change it
static void MeasureMap(void) {
  if (!MapSolids_Run(Measure))
    Print("crawl_measure: no map loaded\n");
}

void CrawlMeasure_Initialize(void) {
  Console_AddCommand("crawl_measure", MeasureMap);
}

void CrawlMeasure_OnCalcRefdef(const ref_params_t* pParams) {
  // NOLINTBEGIN(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  memcpy(g_vecViewOrigin, pParams->vieworg, sizeof(g_vecViewOrigin));
  memcpy(g_vecViewAngles, pParams->viewangles, sizeof(g_vecViewAngles));
  // NOLINTEND(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
}
