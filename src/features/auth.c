#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <dobby.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "auth/ticket.h"
#include "features/auth.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "loader.h"
#include "server.h"

static cvar_t* g_pAuth;
static cvar_t* g_pAuthKey;
static cvar_t* g_pAuthVolumeId;
static cvar_t* g_pAuthAccountId;
static const qboolean* g_pHostInitialized;
static void* (*g_pfnOpenPathId)(const char* pFileName, const char* pOptions, const char* pathID);
// NOLINTBEGIN(readability-identifier-naming)
static int (*g_pfnFilePrintf)(void* file, const char* pFormat, ...);
static void (*g_pfnCloseFile)(void* file);
// NOLINTEND(readability-identifier-naming)
static void (*g_pfnWriteConfigurationOriginal)(void);
static auth_ticket_config_t g_ticketConfig;
static bool g_bNativeConnection;
static uint32_t g_unNativeIp;
static uint16_t g_usNativePort;
static void (*g_pfnSendConnectPacketOriginal)(void);
static void (*g_pfnDisconnect)(void);
// NOLINTBEGIN(readability-identifier-naming)
static int (*g_pfnInitiateGameConnectionOriginal)(void* pData, int cbMaxData, uint64_t steamID,
                                                  uint32_t unIPServer, uint16_t usPortServer,
                                                  int bSecure);
static void (*g_pfnTerminateGameConnectionOriginal)(uint32_t unIPServer, uint16_t usPortServer);
// NOLINTEND(readability-identifier-naming)

#define SETTINGS_FORMAT \
  "cl_auth \"%s\"\ncl_authkey \"%s\"\ncl_auth_volumeid \"%s\"\ncl_auth_accountid \"%s\"\n"

// keep the settings out of `config.cfg`: the engine rewrites it without unregistered cvars, so a
// game run without the mod would drop the auth mode and identity
static void Host_WriteConfiguration(void) {
  g_pfnWriteConfigurationOriginal();

  // a shutdown during startup comes before `auth.cfg` runs and would overwrite it with the defaults
  if (!*g_pHostInitialized)
    return;

  void* pFile = g_pfnOpenPathId("auth.cfg", "w", "GAMECONFIG");
  g_pfnFilePrintf(pFile, SETTINGS_FORMAT, g_pAuth->string, g_pAuthKey->string,
                  g_pAuthVolumeId->string, g_pAuthAccountId->string);
  g_pfnCloseFile(pFile);
}

static void GenerateKey(void) {
  uint8_t rgubRandom[64];
  if (getrandom(rgubRandom, sizeof(rgubRandom), 0) != sizeof(rgubRandom))
    __builtin_trap();

  // copy what real clients send so the key doesn't stand out in the server log: revemu sends its
  // hdd serial as 64 uppercase base36 characters, while the 32-byte formats get xash3d-fwgs's
  // shape, 25 lowercase hex digits of an md5 followed by 7 base36 characters its spoofer picks to
  // steer the steam id; the letters keep reunion treating either as an hdd serial rather than a
  // number
  auth_kind_t kind = AuthTicket_FindKind(g_pAuth->string);
  size_t nHexLength = kind != AUTH_INVALID && AuthTicket_GetKeyLimit(kind) == 32 ? 25 : 0;
  size_t nLength = nHexLength ? 32 : sizeof(rgubRandom);

  char szKey[sizeof(rgubRandom) + 1];
  static const char szHex[] = "0123456789abcdef";
  static const char szBase36[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  for (size_t i = 0; i < nLength; i++)
    szKey[i] = i < nHexLength ? szHex[rgubRandom[i] & 15U]
                              : szBase36[rgubRandom[i] % (sizeof(szBase36) - 1)];
  szKey[nLength] = '\0';

  g_enginefuncs.Cvar_Set("cl_authkey", szKey);
}

static void GenerateVolumeId(void) {
  uint32_t unValue;
  if (getrandom(&unValue, sizeof(unValue), 0) != sizeof(unValue))
    __builtin_trap();

  // a windows volume serial is a full 32-bit number; reunion masks the top bit itself and treats 0
  // as pending, so draw all 32 bits and only avoid 0 (the old `& 0x7fffffff | 0x10000` left bit 31
  // clear and bit 16 set on every id, an obvious tell)
  if (!unValue)
    unValue = 1;

  char szText[11];
  (void)snprintf(szText, sizeof(szText), "%u", unValue);
  g_enginefuncs.Cvar_Set(g_pAuthVolumeId->name, szText);
}

static void GenerateAccountId(void) {
  uint32_t unRandom;
  if (getrandom(&unRandom, sizeof(unRandom), 0) != sizeof(unRandom))
    __builtin_trap();

  // steam account ids are assigned upwards from 1 and currently reach into the ~1.7 billion range;
  // stay inside that window so the id reads like a real account number and lands above the 0/1234
  // values avsmp turns into `STEAM_ID_PENDING`
  uint32_t unValue = 10000000U + unRandom % 1490000000U;

  char szText[11];
  (void)snprintf(szText, sizeof(szText), "%u", unValue);
  g_enginefuncs.Cvar_Set(g_pAuthAccountId->name, szText);
}

static void EnsureIdentity(void) {
  bool bGenerated = false;
  if (!g_pAuthKey->string[0]) {
    GenerateKey();
    bGenerated = true;
  }
  if (!g_pAuthVolumeId->string[0]) {
    GenerateVolumeId();
    bGenerated = true;
  }
  if (!g_pAuthAccountId->string[0]) {
    GenerateAccountId();
    bGenerated = true;
  }

  if (bGenerated)
    Host_WriteConfiguration();
}

static bool ReadIdentifier(const cvar_t* pVariable, uint32_t* punResult) {
  const char* pszText = pVariable->string;
  bool bHexadecimal = pszText[0] == '0' && (pszText[1] == 'x' || pszText[1] == 'X');
  errno = 0;
  char* pszEnd;
  unsigned long long ullValue = strtoull(pszText, &pszEnd, bHexadecimal ? 16 : 10);
  if (pszText[0] < '0' || pszText[0] > '9' || errno || *pszEnd || ullValue > UINT32_MAX) {
    g_enginefuncs.Con_Printf("%s must be an unsigned 32-bit integer (decimal or 0xhex)\n",
                             pVariable->name);

    return false;
  }

  *punResult = (uint32_t)ullValue;

  return true;
}

static bool PrepareTicket(void) {
  g_ticketConfig.kind = AuthTicket_FindKind(g_pAuth->string);
  if (g_ticketConfig.kind == AUTH_INVALID) {
    g_enginefuncs.Con_Printf("unknown cl_auth mode '%s'; use auth to list modes\n",
                             g_pAuth->string);

    return false;
  }

  if (g_ticketConfig.kind != AUTH_STEAM && g_ticketConfig.kind != AUTH_NO_STEAM &&
      g_ticketConfig.kind != AUTH_SETTI)
    EnsureIdentity();

  size_t nKeyLimit = AuthTicket_GetKeyLimit(g_ticketConfig.kind);
  if (nKeyLimit) {
    size_t nKeyLength = strlen(g_pAuthKey->string);
    if (nKeyLength == 0 || nKeyLength > nKeyLimit) {
      g_enginefuncs.Con_Printf(
          "%s requires cl_authkey with 1..%zu bytes; auth regenerate makes one for this mode\n",
          g_pAuth->string, nKeyLimit);

      return false;
    }

    g_ticketConfig.pszKey = g_pAuthKey->string;
  }

  if (g_ticketConfig.kind == AUTH_OLD_REV_EMU || g_ticketConfig.kind == AUTH_STEAM_EMU)
    return ReadIdentifier(g_pAuthVolumeId, &g_ticketConfig.unVolumeId);

  if (g_ticketConfig.kind == AUTH_AVSMP)
    return ReadIdentifier(g_pAuthAccountId, &g_ticketConfig.unAccountId);

  return true;
}

static void CL_SendConnectPacket(void) {
  if (!PrepareTicket()) {
    g_pfnDisconnect();

    return;
  }

  g_pfnSendConnectPacketOriginal();
}

// NOLINTBEGIN(readability-identifier-naming)
static int Steam_GSInitiateGameConnection(void* pData, int cbMaxData, uint64_t steamID,
                                          uint32_t unIPServer, uint16_t usPortServer, int bSecure) {
  if (g_ticketConfig.kind == AUTH_STEAM) {
    // steam reports the server it is given to friends; it only warns about a zero address and the
    // ticket doesn't carry it, so a zero one still connects and shows just the game. the engine
    // passes the address in `netadr_t` byte order
    netadr_t address = {.type = NA_IP, .port = usPortServer};
    memcpy(address.ip, &unIPServer, sizeof(address.ip));
    if (Server_IsFeatureEnabledAt(FEATURE_HIDE_SERVER, &address)) {
      steamID = 0;
      unIPServer = 0;
      usPortServer = 0;
    }

    g_bNativeConnection = true;
    g_unNativeIp = unIPServer;
    g_usNativePort = usPortServer;

    return g_pfnInitiateGameConnectionOriginal(pData, cbMaxData, steamID, unIPServer, usPortServer,
                                               bSecure);
  }

  size_t nSize = AuthTicket_GetSize(g_ticketConfig.kind);
  AuthTicket_Generate(pData, &g_ticketConfig);
  g_enginefuncs.Con_Printf("auth: %s (%zu-byte ticket)\n", AuthTicket_GetName(g_ticketConfig.kind),
                           nSize);

  return (int)nSize;
}
// NOLINTEND(readability-identifier-naming)

// steam finds the server to drop by the address it was initiated with
// NOLINTNEXTLINE(readability-identifier-naming)
static void Steam_GSTerminateGameConnection(uint32_t unIPServer, uint16_t usPortServer) {
  if (g_bNativeConnection)
    g_pfnTerminateGameConnectionOriginal(g_unNativeIp, g_usNativePort);

  g_bNativeConnection = false;
}

static void PrintStatus(void) {
  g_enginefuncs.Con_Printf(SETTINGS_FORMAT, g_pAuth->string, g_pAuthKey->string,
                           g_pAuthVolumeId->string, g_pAuthAccountId->string);
  g_enginefuncs.Con_Printf("auth <mode> | regenerate\nmodes:");
  for (int i = 0; i < AUTH_KIND_COUNT; i++)
    g_enginefuncs.Con_Printf(" %s", AuthTicket_GetName((auth_kind_t)i));

  g_enginefuncs.Con_Printf("\n");
}

static void Auth_Command(void) {
  if (g_enginefuncs.Cmd_Argc() != 2) {
    PrintStatus();

    return;
  }

  char* pszArgument = g_enginefuncs.Cmd_Argv(1);
  if (strcmp(pszArgument, "regenerate") == 0) {
    GenerateKey();
    GenerateVolumeId();
    GenerateAccountId();
    Host_WriteConfiguration();
    PrintStatus();

    return;
  }

  if (AuthTicket_FindKind(pszArgument) == AUTH_INVALID) {
    g_enginefuncs.Con_Printf("unknown auth mode '%s'; use auth to list modes\n", pszArgument);

    return;
  }

  g_enginefuncs.Cvar_Set("cl_auth", pszArgument);
  Host_WriteConfiguration();
  g_enginefuncs.Con_Printf("auth: %s\n", g_pAuth->string);
}

void Auth_Initialize(void) {
  // no default mode: connecting without a chosen one fails instead of exposing the steam account
  g_pAuth = g_enginefuncs.pfnRegisterVariable("cl_auth", "", 0);
  g_pAuthKey = g_enginefuncs.pfnRegisterVariable("cl_authkey", "", 0);
  g_pAuthVolumeId = g_enginefuncs.pfnRegisterVariable("cl_auth_volumeid", "", 0);
  g_pAuthAccountId = g_enginefuncs.pfnRegisterVariable("cl_auth_accountid", "", 0);
  g_enginefuncs.pfnAddCommand("auth", Auth_Command);

  Dl_info engineInfo;
  if (!dladdr((void*)g_enginefuncs.pfnGetCvarFloat, &engineInfo))
    __builtin_trap();

  void* pEngineModule = dlopen(engineInfo.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
  if (!pEngineModule)
    __builtin_trap();

  void* pSendConnectPacket = RealDlsym(pEngineModule, "CL_SendConnectPacket");
  void* pInitiateGameConnection = RealDlsym(pEngineModule, "Steam_GSInitiateGameConnection");
  void* pTerminateGameConnection = RealDlsym(pEngineModule, "Steam_GSTerminateGameConnection");
  void* pWriteConfiguration = RealDlsym(pEngineModule, "Host_WriteConfiguration");
  // NOLINTNEXTLINE(readability-identifier-naming)
  void (*pfnAddText)(const char* text) = RealDlsym(pEngineModule, "Cbuf_AddText");
  g_pfnDisconnect = RealDlsym(pEngineModule, "CL_Disconnect");
  g_pHostInitialized = RealDlsym(pEngineModule, "host_initialized");
  g_pfnOpenPathId = RealDlsym(pEngineModule, "FS_OpenPathID");
  g_pfnFilePrintf = RealDlsym(pEngineModule, "FS_FPrintf");
  g_pfnCloseFile = RealDlsym(pEngineModule, "FS_Close");
  if (!pSendConnectPacket || !pInitiateGameConnection || !pTerminateGameConnection ||
      !pWriteConfiguration || !pfnAddText || !g_pfnDisconnect || !g_pHostInitialized ||
      !g_pfnOpenPathId || !g_pfnFilePrintf || !g_pfnCloseFile)
    __builtin_trap();

  pfnAddText("exec auth.cfg\n");

  if (DobbyHook(pSendConnectPacket, CL_SendConnectPacket,
                (void**)&g_pfnSendConnectPacketOriginal) != 0)
    __builtin_trap();

  if (DobbyHook(pInitiateGameConnection, Steam_GSInitiateGameConnection,
                (void**)&g_pfnInitiateGameConnectionOriginal) != 0)
    __builtin_trap();

  if (DobbyHook(pWriteConfiguration, Host_WriteConfiguration,
                (void**)&g_pfnWriteConfigurationOriginal) != 0)
    __builtin_trap();

  if (DobbyHook(pTerminateGameConnection, Steam_GSTerminateGameConnection,
                (void**)&g_pfnTerminateGameConnectionOriginal) != 0)
    __builtin_trap();

  dlclose(pEngineModule);
}
