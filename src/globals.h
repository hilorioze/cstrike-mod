#pragma once

#include "goldsrc/abi.h"

extern cl_enginefunc_t g_enginefuncs;

typedef struct {
  // NOLINTBEGIN(readability-identifier-naming)
  int (*pfnHUD_VidInit)(void);
  void (*pfnCL_CreateMove)(float frametime, usercmd_t* cmd, int active);
  int (*pfnCL_IsThirdPerson)(void);
  void (*pfnV_CalcRefdef)(ref_params_t* pparams);
  void (*pfnHUD_PostRunCmd)(local_state_t* from, local_state_t* to, usercmd_t* cmd, int runfuncs,
                            double time, unsigned int random_seed);
  int (*pfnHUD_AddEntity)(int type, cl_entity_t* ent, const char* modelname);
  int (*pfnHUD_AddEntityNative)(int type, cl_entity_t* ent, const char* modelname);
  void (*pfnHUD_DrawNormalTriangles)(void);
  int (*pfnHUD_Key_Event)(int down, int keynum, const char* pszCurrentBinding);
  int (*pfnInitialize)(cl_enginefunc_t* pEnginefuncs, int iVersion);
  int (*pfnHUD_GetStudioModelInterface)(int version, void** ppinterface,
                                        engine_studio_api_t* pstudio);
  // last: a reloaded copy moves the state over by the earlier copy's size, the fields before it
  // keep their places
  void (*pfnHUD_Frame)(double time);
  // NOLINTEND(readability-identifier-naming)
} client_orig_funcs_t;

extern client_orig_funcs_t g_clientOrigFuncs;
extern engine_studio_api_t g_engineStudio;
