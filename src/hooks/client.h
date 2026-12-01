#pragma once

#include "goldsrc/abi.h"

// NOLINTBEGIN(readability-identifier-naming)
int Initialize(cl_enginefunc_t* pEnginefuncs, int iVersion);
int HUD_VidInit(void);
void HUD_Frame(double time);
void CL_CreateMove(float frametime, usercmd_t* cmd, int active);
int CL_IsThirdPerson(void);
void V_CalcRefdef(ref_params_t* pparams);
void HUD_PostRunCmd(local_state_t* from, local_state_t* to, usercmd_t* cmd, int runfuncs,
                    double time, unsigned int random_seed);
int HUD_AddEntity(int type, cl_entity_t* ent, const char* modelname);
int HUD_AddEntityNative(int type, cl_entity_t* ent, const char* modelname);
void HUD_DrawNormalTriangles(void);
int HUD_Key_Event(int down, int keynum, const char* pszCurrentBinding);
// NOLINTEND(readability-identifier-naming)
