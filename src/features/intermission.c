#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <stdint.h>

#include "codepatch.h"
#include "features/intermission.h"
#include "globals.h"
#include "loader.h"

void Intermission_Initialize(void) {
  Dl_info engineInfo;
  if (!dladdr((void*)g_enginefuncs.pfnGetCvarFloat, &engineInfo))
    __builtin_trap();

  void* pEngineModule = dlopen(engineInfo.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
  if (!pEngineModule)
    __builtin_trap();

  uint8_t* pubParseIntermission = RealDlsym(pEngineModule, "CL_Parse_Intermission");
  if (!pubParseIntermission)
    __builtin_trap();

  // `svc_intermission` has no payload; return before it sets `cl.intermission`, which stops
  // prediction, mouse look and the normal hud
  static uint8_t rgubReturnInstruction[] = {0xc3};
  CodePatch_Apply(pubParseIntermission, rgubReturnInstruction, sizeof(rgubReturnInstruction));

  dlclose(pEngineModule);
}
