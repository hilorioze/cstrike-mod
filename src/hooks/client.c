#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "console.h"
#include "cstrike/player_state.h"
#include "features/auth.h"
#include "features/autoflashlight.h"
#include "features/autopistol.h"
#include "features/autoreload.h"
#include "features/autoshotgun.h"
#include "features/autouse.h"
#include "features/bhop.h"
#include "features/bot.h"
#include "features/buyammo.h"
#include "features/ceasefire.h"
#include "features/chat.h"
#include "features/crosshair.h"
#include "features/cstatus.h"
#include "features/cuserinfo.h"
#include "features/freecam.h"
#include "features/health_warning.h"
#include "features/intermission.h"
#include "features/mouse_wheel.h"
#include "features/nvg.h"
#include "features/passable_brush.h"
#include "features/player_render.h"
#include "features/scoreboard.h"
#include "features/screen_fade.h"
#include "features/smoke_field.h"
#include "features/use_assist.h"
#include "features/voice.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "goldsrc/engine.h"
#include "hooks/client.h"
#include "loader.h"
#include "reload.h"

typedef struct {
  int (*pfnMsgFunc_ItemStatus)(const char* pszName, int iSize, void* pbuf);
  int (*pfnMsgFunc_Money)(const char* pszName, int iSize, void* pbuf);
  int (*pfnMsgFunc_TeamInfo)(const char* pszName, int iSize, void* pbuf);
} usermsg_orig_funcs_t;

static bool g_bClientIsProxy;

static usermsg_orig_funcs_t g_usermsgOrigFuncs;

static struct {
  // NOLINTNEXTLINE(readability-identifier-naming)
  void (*pfnBEGIN_READ)(void* buf, int size);
  int (*pfnREAD_BYTE)(void);
  int (*pfnREAD_LONG)(void);
  const char* (*pfnREAD_STRING)(void);
} g_parsemsg;

static void (*g_pfnKeyDown)(kbutton_t* b);

static struct {
  const char* pszName;
  const char* pszButtonSymbol;
  kbutton_t* pButton;
  void (*pfnOriginal)(void);
} g_rgInputCommands[] = {
    {.pszName = "+attack", .pszButtonSymbol = "in_attack"},
    {.pszName = "+attack2", .pszButtonSymbol = "in_attack2"},
    {.pszName = "+back", .pszButtonSymbol = "in_back"},
    {.pszName = "+duck", .pszButtonSymbol = "in_duck"},
    {.pszName = "+forward", .pszButtonSymbol = "in_forward"},
    {.pszName = "+jump", .pszButtonSymbol = "in_jump"},
    {.pszName = "+moveleft", .pszButtonSymbol = "in_moveleft"},
    {.pszName = "+moveright", .pszButtonSymbol = "in_moveright"},
    {.pszName = "+use", .pszButtonSymbol = "in_use"},
};

static void HandleKeyDown(void) {
  const char* pszName = g_enginefuncs.Cmd_Argv(0);
  for (size_t i = 0; i < sizeof(g_rgInputCommands) / sizeof(g_rgInputCommands[0]); i++) {
    if (strcmp(pszName, g_rgInputCommands[i].pszName) != 0)
      continue;

    // register the press without the spectator menu, mode switches or target changes
    if (Freecam_IsEnabled())
      g_pfnKeyDown(g_rgInputCommands[i].pButton);
    else
      g_rgInputCommands[i].pfnOriginal();

    return;
  }
}

// NOLINTNEXTLINE(readability-identifier-naming)
static int pfnAddCommand(char* cmd_name, void (*pfnFunction)(void)) {
  for (size_t i = 0; i < sizeof(g_rgInputCommands) / sizeof(g_rgInputCommands[0]); i++) {
    if (strcmp(cmd_name, g_rgInputCommands[i].pszName) != 0)
      continue;

    g_rgInputCommands[i].pfnOriginal = pfnFunction;

    return g_enginefuncs.pfnAddCommand(cmd_name, HandleKeyDown);
  }

  return g_enginefuncs.pfnAddCommand(cmd_name, pfnFunction);
}

static void pfnFillRGBA(int x, int y, int w, int h, int r, int g, int b, int a) {
  if (Nvg_ShouldSuppressOverlay(x, y, w, h, r, g, b, a))
    return;

  g_enginefuncs.pfnFillRGBA(x, y, w, h, r, g, b, a);
}

static int MsgFunc_ItemStatus(const char* pszName, int iSize, void* pbuf) {
  g_parsemsg.pfnBEGIN_READ(pbuf, iSize);

  int iItemStatus = g_parsemsg.pfnREAD_BYTE();

  Nvg_OnItemStatus(iItemStatus);

  return g_usermsgOrigFuncs.pfnMsgFunc_ItemStatus(pszName, iSize, pbuf);
}

static int MsgFunc_Money(const char* pszName, int iSize, void* pbuf) {
  g_parsemsg.pfnBEGIN_READ(pbuf, iSize);

  int iDollars = g_parsemsg.pfnREAD_LONG();

  BuyAmmo_OnMoney(iDollars);

  return g_usermsgOrigFuncs.pfnMsgFunc_Money(pszName, iSize, pbuf);
}

static int MsgFunc_TeamInfo(const char* pszName, int iSize, void* pbuf) {
  g_parsemsg.pfnBEGIN_READ(pbuf, iSize);

  int iPlayer = g_parsemsg.pfnREAD_BYTE();

  PlayerState_SetTeamFromName(iPlayer, g_parsemsg.pfnREAD_STRING());

  return g_usermsgOrigFuncs.pfnMsgFunc_TeamInfo(pszName, iSize, pbuf);
}

// NOLINTNEXTLINE(misc-unused-parameters)
static int MsgFunc_ClCorpse(const char* pszName, int iSize, void* pbuf) {
  return 1;
}

// NOLINTNEXTLINE(readability-identifier-naming)
static int pfnHookUserMsg(char* pszName, int (*pfn)(const char*, int, void*)) {
  if (strcmp(pszName, "ClCorpse") == 0)
    return g_enginefuncs.pfnHookUserMsg(pszName, MsgFunc_ClCorpse);

  if (strcmp(pszName, "ItemStatus") == 0) {
    g_usermsgOrigFuncs.pfnMsgFunc_ItemStatus = pfn;

    return g_enginefuncs.pfnHookUserMsg(pszName, MsgFunc_ItemStatus);
  }

  if (strcmp(pszName, "Money") == 0) {
    g_usermsgOrigFuncs.pfnMsgFunc_Money = pfn;

    return g_enginefuncs.pfnHookUserMsg(pszName, MsgFunc_Money);
  }

  if (strcmp(pszName, "TeamInfo") == 0) {
    g_usermsgOrigFuncs.pfnMsgFunc_TeamInfo = pfn;

    return g_enginefuncs.pfnHookUserMsg(pszName, MsgFunc_TeamInfo);
  }

  return g_enginefuncs.pfnHookUserMsg(pszName, pfn);
}

// NOLINTNEXTLINE(readability-identifier-naming)
static void pfnGetPlayerInfo(int ent_num, hud_player_info_t* pinfo) {
  g_enginefuncs.pfnGetPlayerInfo(ent_num, pinfo);

  Bot_ApplyPlayerInfo(ent_num, pinfo);
}

// NOLINTNEXTLINE(readability-identifier-naming)
static const char* PlayerInfo_ValueForKey(int playerNum, const char* key) {
  const char* pszValue = g_enginefuncs.PlayerInfo_ValueForKey(playerNum, key);

  return Bot_OverridePlayerInfoValue(playerNum, key, pszValue);
}

// NOLINTNEXTLINE(misc-unused-parameters,bugprone-easily-swappable-parameters,readability-identifier-naming)
static void V_ApplyShake(float* origin, float* angles, float factor) {
}

static void ResolveParsemsg(void* pClientModule) {
  g_parsemsg.pfnBEGIN_READ = RealDlsym(pClientModule, "_Z10BEGIN_READPvi");
  g_parsemsg.pfnREAD_BYTE = RealDlsym(pClientModule, "_Z9READ_BYTEv");
  g_parsemsg.pfnREAD_LONG = RealDlsym(pClientModule, "_Z9READ_LONGv");
  g_parsemsg.pfnREAD_STRING = RealDlsym(pClientModule, "_Z11READ_STRINGv");

  if (!g_parsemsg.pfnBEGIN_READ || !g_parsemsg.pfnREAD_BYTE || !g_parsemsg.pfnREAD_LONG ||
      !g_parsemsg.pfnREAD_STRING)
    __builtin_trap();
}

static void ResolveInput(void* pClientModule) {
  g_pfnKeyDown = RealDlsym(pClientModule, "_Z7KeyDownP9kbutton_s");
  for (size_t i = 0; i < sizeof(g_rgInputCommands) / sizeof(g_rgInputCommands[0]); i++)
    g_rgInputCommands[i].pButton = RealDlsym(pClientModule, g_rgInputCommands[i].pszButtonSymbol);
}

static bool IsCsldrProxy(void* pModule) {
  const char** ppszProgramVersion = (const char**)RealDlsym(pModule, "programVersion");
  if (!ppszProgramVersion || !*ppszProgramVersion)
    return false;

  return strncmp(*ppszProgramVersion, "\ncsldr version:", sizeof("\ncsldr version:") - 1) == 0;
}

static void* ResolveClientModule(void) {
  Dl_info clientInfo;
  if (!dladdr((void*)g_clientOrigFuncs.pfnInitialize, &clientInfo))
    __builtin_trap();

  void* pImmediateModule = dlopen(clientInfo.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
  if (!pImmediateModule)
    __builtin_trap();

  g_bClientIsProxy = IsCsldrProxy(pImmediateModule);
  if (!g_bClientIsProxy)
    return pImmediateModule;

  dlclose(pImmediateModule);

  size_t nClientDirectoryLength = strlen(clientInfo.dli_fname) - strlen("client.so");
  char szClientPath[nClientDirectoryLength + sizeof("client_orig.so")];
  // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
  (void)snprintf(szClientPath, sizeof(szClientPath), "%.*sclient_orig.so",
                 (int)nClientDirectoryLength, clientInfo.dli_fname);

  void* pClientOrigModule = dlopen(szClientPath, RTLD_LAZY | RTLD_NOLOAD);
  if (!pClientOrigModule)
    __builtin_trap();

  return pClientOrigModule;
}

// a copy started by an earlier one that didn't take `HUD_Frame` over puts itself into the engine's
// table of the client's exports
static void HookFrame(void) {
  if (g_clientOrigFuncs.pfnHUD_Frame)
    return;

  void** ppClientFuncs = Engine_FindSymbol("cl_funcs");
  g_clientOrigFuncs.pfnHUD_Frame = ppClientFuncs[CL_FUNCS_HUD_FRAME];
  ppClientFuncs[CL_FUNCS_HUD_FRAME] = (void*)HUD_Frame;
}

// the first copy of the library runs it from `Initialize` and every rebuilt one once it takes over:
// commands and variables are added when the game lacks them, and the hooks and patches of a feature
// are put in by the first copy that has the feature
static void InitializeFeatures(void) {
  HookFrame();
  void* pClientModule = ResolveClientModule();
  ResolveParsemsg(pClientModule);
  ResolveInput(pClientModule);

  Auth_Initialize();
  Nvg_Initialize(pClientModule);
  Crosshair_Initialize(pClientModule);
  Chat_Initialize(pClientModule);
  HealthWarning_Initialize(pClientModule);
  Intermission_Initialize();
  AutoFlashlight_Initialize();
  MouseWheel_Initialize();
  Freecam_Initialize();
  Voice_Initialize();

  Console_AddCommand("cstatus", CStatus_Command);
  Console_AddCommand("cuserinfo", CUserinfo_Command);

  Scoreboard_Initialize(pClientModule);

  dlclose(pClientModule);
}

int Initialize(cl_enginefunc_t* pEnginefuncs, int iVersion) {
  g_enginefuncs = *pEnginefuncs;
  InitializeFeatures();

  pEnginefuncs->pfnAddCommand = pfnAddCommand;
  pEnginefuncs->pfnHookUserMsg = pfnHookUserMsg;
  pEnginefuncs->pfnFillRGBA = pfnFillRGBA;
  pEnginefuncs->pfnGetPlayerInfo = pfnGetPlayerInfo;
  pEnginefuncs->PlayerInfo_ValueForKey = PlayerInfo_ValueForKey;
  pEnginefuncs->V_ApplyShake = V_ApplyShake;

  return g_clientOrigFuncs.pfnInitialize(pEnginefuncs, iVersion);
}

int HUD_VidInit(void) {
  Freecam_Reset();

  return g_clientOrigFuncs.pfnHUD_VidInit();
}

// the engine calls it every frame, in the menu too
// NOLINTNEXTLINE(readability-identifier-naming,misc-no-recursion)
void HUD_Frame(double time) {
  // a rebuilt library takes over before anything else, so it runs the whole frame; the calls lead
  // to its functions now
  if (Reload_Poll()) {
    InitializeFeatures();
    HUD_Frame(time);

    return;
  }

  g_clientOrigFuncs.pfnHUD_Frame(time);
}

// NOLINTNEXTLINE(readability-identifier-naming)
void CL_CreateMove(float frametime, usercmd_t* cmd, int active) {
  // a copy that took over from one polling for rebuilds here, before `HUD_Frame` was taken over,
  // has yet to set itself up
  if (!g_clientOrigFuncs.pfnHUD_Frame)
    InitializeFeatures();

  Freecam_BeforeCreateMove();
  g_clientOrigFuncs.pfnCL_CreateMove(frametime, cmd, active);

  unsigned short usPlayerButtons = cmd->buttons;  // before any feature releases attack

  // auto-reload tells the player's own attack presses apart, so it sees the command before the
  // features releasing attack
  if (active) {
    AutoReload_CreateMove(cmd);
    AutoPistol_CreateMove(cmd);
    AutoShotgun_CreateMove(cmd);
    Bhop_CreateMove(cmd);
    UseAssist_CreateMove(frametime, cmd);
    AutoUse_CreateMove(frametime, cmd);
    AutoFlashlight_CreateMove(cmd);
    Ceasefire_CreateMove(frametime, cmd, usPlayerButtons);
  }

  Freecam_CreateMove(frametime, cmd, active);
}

int CL_IsThirdPerson(void) {
  // let the engine include the local player and hide the first-person weapon
  if (Freecam_IsEnabled())
    return 1;

  return g_clientOrigFuncs.pfnCL_IsThirdPerson();
}

void V_CalcRefdef(ref_params_t* pparams) {
  ScreenFade_Apply();

  int iSecondaryView = pparams->nextView;
  g_clientOrigFuncs.pfnV_CalcRefdef(pparams);

  if (!iSecondaryView)
    Freecam_CalcRefdef(pparams);
}

// NOLINTBEGIN(readability-identifier-naming)
void HUD_PostRunCmd(local_state_t* from, local_state_t* to, usercmd_t* cmd, int runfuncs,
                    double time, unsigned int random_seed) {
  g_clientOrigFuncs.pfnHUD_PostRunCmd(from, to, cmd, runfuncs, time, random_seed);

  AutoPistol_OnPostRunCmd(to);
  AutoReload_OnPostRunCmd(to);
  AutoShotgun_OnPostRunCmd(to);
  Bhop_OnPostRunCmd(to);
  AutoUse_OnPostRunCmd(to);
  UseAssist_OnPostRunCmd(to);
  AutoFlashlight_OnPostRunCmd(to);
  Ceasefire_OnPostRunCmd(to);
}
// NOLINTEND(readability-identifier-naming)

// NOLINTNEXTLINE(readability-identifier-naming)
int HUD_AddEntity(int type, cl_entity_t* ent, const char* modelname) {
  PlayerRender_ApplyEntity(type, ent, modelname);
  PassableBrush_ApplyEntity(ent);
  SmokeField_ApplyEntity(type, ent);

  int iResult = g_clientOrigFuncs.pfnHUD_AddEntity(type, ent, modelname);

  // a proxy's zero result can mean its own renderer accepted the entity
  return !g_bClientIsProxy && Freecam_IsEnabled() ? 1 : iResult;
}

// NOLINTNEXTLINE(readability-identifier-naming)
int HUD_AddEntityNative(int type, cl_entity_t* ent, const char* modelname) {
  int iResult = g_clientOrigFuncs.pfnHUD_AddEntityNative(type, ent, modelname);

  // keep the observed player visible when the main view or inset is in-eye
  return Freecam_IsEnabled() ? 1 : iResult;
}

void HUD_DrawNormalTriangles(void) {
  // keep the spectator overview out of the detached 3d view
  if (!Freecam_IsEnabled())
    g_clientOrigFuncs.pfnHUD_DrawNormalTriangles();
}

// NOLINTNEXTLINE(readability-identifier-naming)
int HUD_Key_Event(int down, int keynum, const char* pszCurrentBinding) {
  AutoFlashlight_HandleKeyEvent(down, keynum, pszCurrentBinding);

  if (Nvg_HandleKeyEvent(down, pszCurrentBinding))
    return 0;

  return g_clientOrigFuncs.pfnHUD_Key_Event(down, keynum, pszCurrentBinding);
}
