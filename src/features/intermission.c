#include <stdint.h>

#include "codepatch.h"
#include "features/intermission.h"
#include "goldsrc/engine.h"

void Intermission_Initialize(void) {
  uint8_t* pubParseIntermission = Engine_FindSymbol("CL_Parse_Intermission");

  // `svc_intermission` has no payload; return before it sets `cl.intermission`, which stops
  // prediction, mouse look and the normal hud
  static uint8_t rgubReturnInstruction[] = {0xc3};
  CodePatch_Apply(pubParseIntermission, rgubReturnInstruction, sizeof(rgubReturnInstruction));
}
