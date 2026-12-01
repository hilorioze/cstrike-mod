#pragma once

#include <stdbool.h>

// runs traces against the world and every brush entity solid when the map spawned, rather than the
// ones the server last sent, which are only those in sight of the player; false with no map loaded
bool MapSolids_Run(void (*pfnTraces)(void));
