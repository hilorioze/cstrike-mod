#pragma once

#include <stdbool.h>

#include "goldsrc/abi.h"

#define HITGROUP_HEAD 1

// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/player.h#L63
#define MAX_PLAYER_USE_RADIUS 64.0F

// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/util.h#L42
#define VIEW_FIELD_NARROW 0.7F

// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/cbase.h#L505
#define SF_BUTTON_TOUCH_ONLY (1U << 8U)
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/buttons.h#L74
#define SF_MOMENTARY_DOOR (1U << 0U)
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/buttons.h#L144
#define SF_BTARGET_USE (1U << 0U)
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/doors.h#L38
#define SF_DOOR_USE_ONLY (1U << 8U)

// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/pm_shared/pm_shared.cpp#L2057-L2066
// how far a grounded player's origin rises when the standing hull replaces the ducked one
#define DUCK_HULL_RISE 18.0F
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/util.h#L88
// how far above the ducked hull's origin a ducked player's eyes are
#define DUCK_VIEW_HEIGHT 12.0F
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/pm_shared/pm_shared.cpp#L1646-L1665
// how far under a player the ground they're on is looked for: with none that near they're falling
#define GROUND_REACH 2.0F
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/dlls/util.h#L78-L79
// how far the player hull reaches from its origin to each side
#define HULL_HALF_WIDTH 16.0F
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/pm_shared/pm_shared.cpp#L2629
// how high a jump lifts a player at the default gravity
#define JUMP_HEIGHT 45.0F
// https://github.com/rehlds/ReGameDLL_CS/blob/1f16a7f25c14225931f8df1abc51f68d18ded839/regamedll/pm_shared/pm_shared.cpp#L1661
// the least upward slant of a floor a player stands on instead of sliding down
#define MIN_FLOOR_NORMAL_Z 0.7F

#define MAX_PLAYERS 32

#define OBS_NONE 0
#define OBS_CHASE_LOCKED 1
#define OBS_CHASE_FREE 2
#define OBS_ROAMING 3
#define OBS_IN_EYE 4
#define OBS_MAP_FREE 5
#define OBS_MAP_CHASE 6

#define TEAM_UNASSIGNED 0
#define TEAM_TERRORIST 1
#define TEAM_CT 2
#define TEAM_SPECTATOR 3

#define WEAPON_NONE 0
#define WEAPON_P228 1
#define WEAPON_GLOCK 2
#define WEAPON_SCOUT 3
#define WEAPON_HEGRENADE 4
#define WEAPON_XM1014 5
#define WEAPON_C4 6
#define WEAPON_MAC10 7
#define WEAPON_AUG 8
#define WEAPON_SMOKEGRENADE 9
#define WEAPON_ELITE 10
#define WEAPON_FIVESEVEN 11
#define WEAPON_UMP45 12
#define WEAPON_SG550 13
#define WEAPON_GALIL 14
#define WEAPON_FAMAS 15
#define WEAPON_USP 16
#define WEAPON_GLOCK18 17
#define WEAPON_AWP 18
#define WEAPON_MP5N 19
#define WEAPON_M249 20
#define WEAPON_M3 21
#define WEAPON_M4A1 22
#define WEAPON_TMP 23
#define WEAPON_G3SG1 24
#define WEAPON_FLASHBANG 25
#define WEAPON_DEAGLE 26
#define WEAPON_SG552 27
#define WEAPON_AK47 28
#define WEAPON_KNIFE 29
#define WEAPON_P90 30

#define WPNSTATE_GLOCK18_BURST_MODE (1U << 1U)

typedef struct {
  vec_t x;
  vec_t y;
  vec_t z;
} Vector;

typedef struct extra_player_info_s {
  short frags;
  short deaths;
  short team_id;
  int has_c4;
  int vip;
  Vector origin;
  float radarflash;
  int radarflashon;
  int radarflashes;
  short playerclass;
  short teamnumber;
  char teamname[16];
  bool dead;
  float showhealth;
  int health;
  char location[32];
  int sb_health;
  int sb_account;
  int has_defuse_kit;
} extra_player_info_t;

typedef struct {
  int x;
  int y;
} POSITION;

typedef struct {
  void* vtable;
  POSITION m_pos;
  int m_type;
  int m_iFlags;
} CHudBase;

typedef struct {
  unsigned char r;
  unsigned char g;
  unsigned char b;
  unsigned char a;
} RGBA;

typedef struct {
  float fExpire;
  float fBaseline;
  int x;
  int y;
} DAMAGE_IMAGE;

typedef struct overviewInfo_s {
  char map[64];
  Vector origin;
  float zoom;
  int layers;
  float layersHeights[1];
  char layersImages[1][255];
  qboolean rotated;
  int insetWindowX;
  int insetWindowY;
  int insetWindowHeight;
  int insetWindowWidth;
} overviewInfo_t;

typedef struct overviewEntity_s {
  HSPRITE hSprite;
  cl_entity_t* entity;
  double killTime;
} overviewEntity_t;

typedef struct {
  void* vtable;
  Vector m_StartPoint;
  Vector m_EndPoint;
  Vector m_StartAngle;
  Vector m_EndAngle;
  Vector m_Center;
  float m_StartFov;
  float m_EndFov;
  bool m_SmoothStart;
  bool m_SmoothEnd;
} CInterpolation;

typedef struct cameraWayPoint_s {
  float time;
  Vector position;
  Vector angle;
  float fov;
  int flags;
} cameraWayPoint_t;

typedef struct {
  client_textmessage_t* pMessage;
  unsigned int font;
  wchar_t args[4][64];
  int numArgs;
} client_message_t;

typedef struct {
  client_textmessage_t* pMessage;
  float time;
  int x;
  int y;
  int totalWidth;
  int totalHeight;
  int width;
  int lines;
  int lineLength;
  int length;
  int r;
  int g;
  int b;
  int text;
  int fadeBlend;
  float charTime;
  float fadeTime;
} message_parms_t;

typedef struct {
  char szSpriteName[24];
  HSPRITE spr;
  wrect_t rc;
  unsigned char r;
  unsigned char g;
  unsigned char b;
  int bFlash;
} icon_sprite_t;

typedef struct {
  CHudBase base;
  float m_fFade;
  RGBA m_rgba;
  void* m_pWeapon;
  int m_HUD_bucket0;
  int m_HUD_selection;
  HSPRITE m_hObserverCrosshair;
  wrect_t m_rcObserverCrosshair;
  int m_bObserverCrosshair;
  int m_iAmmoLastCheck;
  float m_flCrosshairDistance;
  int m_iAlpha;
  int m_R;
  int m_G;
  int m_B;
  int m_cvarR;
  int m_cvarG;
  int m_cvarB;
  int m_iCurrentCrosshair;
  bool m_bAdditive;
  int m_iCrosshairScaleBase;
} CHudAmmo;

typedef struct {
  CHudBase base;
  int m_iHealth;
  int m_HUD_dmg_bio;
  int m_HUD_cross;
  float m_fFade;
  float m_fAttackFront;
  float m_fAttackRear;
  float m_fAttackLeft;
  float m_fAttackRight;
  bool m_bTrackArray[65];
  int m_iPlayerLastPointedAt;
  int m_iPlayerNum;
  bool m_bDrawRadar;
  HSPRITE m_hSprite;
  HSPRITE m_hDamage;
  wrect_t* m_hrad;
  wrect_t* m_hradopaque;
  HSPRITE m_hRadar;
  HSPRITE m_hRadaropaque;
  DAMAGE_IMAGE m_dmg[12];
  int m_bitsDamage;
} CHudHealth;

typedef struct {
  CHudBase base;
  int m_iDrawCycle;
  client_textmessage_t m_HUDMessages[8];
  char m_HUDMessageText[8][128];
  int m_lastHudMessage;
  overviewInfo_t m_OverviewData;
  overviewEntity_t m_OverviewEntities[128];
  int m_iObserverFlags;
  int m_iSpectatorNumber;
  float m_mapZoom;
  Vector m_mapOrigin;
  cvar_t* m_drawnames;
  cvar_t* m_drawcone;
  cvar_t* m_drawstatus;
  cvar_t* m_autoDirector;
  cvar_t* m_pip;
  cvar_t* m_scoreboard;
  cvar_t* m_mode;
  qboolean m_chatEnabled;
  qboolean m_IsInterpolating;
  int m_ChaseEntity;
  int m_WayPoint;
  int m_NumWayPoints;
  Vector m_cameraOrigin;
  Vector m_cameraAngles;
  CInterpolation m_WayInterpolation;
  Vector m_vPlayerPos[64];
  HSPRITE m_hsprPlayerBlue;
  HSPRITE m_hsprPlayerRed;
  HSPRITE m_hsprPlayer;
  HSPRITE m_hsprPlayerVIP;
  HSPRITE m_hsprPlayerC4;
  HSPRITE m_hsprCamera;
  HSPRITE m_hsprPlayerDead;
  HSPRITE m_hsprViewcone;
  HSPRITE m_hsprUnkownMap;
  HSPRITE m_hsprBeam;
  HSPRITE m_hsprBomb;
  HSPRITE m_hsprHostage;
  HSPRITE m_hsprBackpack;
  model_t* m_MapSprite;
  float m_flNextObserverInput;
  float m_FOV;
  float m_zoomDelta;
  float m_moveDelta;
  int m_lastPrimaryObject;
  int m_lastSecondaryObject;
  float m_lastAutoDirector;
  cameraWayPoint_t m_CamPath[32];
} CHudSpectator;

typedef struct {
  CHudBase base;
  int m_iGeigerRange;
} CHudGeiger;

typedef struct {
  CHudBase base;
  int m_HUD_suit_empty;
  int m_HUD_suit_full;
  int m_HUD_suithelmet_empty;
  int m_HUD_suithelmet_full;
  int m_iBat;
  float m_fFade;
  int m_iArmorType;
} CHudBattery;

typedef struct {
  CHudBase base;
  HSPRITE m_hSprite;
  int m_iPos;
} CHudTrain;

typedef struct {
  CHudBase base;
  HSPRITE m_hSprite1;
  HSPRITE m_hSprite2;
  HSPRITE m_hBeam;
  wrect_t* m_prc1;
  wrect_t* m_prc2;
  wrect_t* m_prcBeam;
  float m_flBat;
  int m_iBat;
  int m_fOn;
  float m_fFade;
  int m_iWidth;
} CHudFlashlight;

typedef struct {
  CHudBase base;
  client_message_t m_pMessages[16];
  float m_startTime[16];
  message_parms_t m_parms;
  float m_gameTitleTime;
  client_textmessage_t* m_pGameTitle;
  int m_HUD_title_life;
  int m_HUD_title_half;
} CHudMessage;

typedef struct {
  CHudBase base;
  char m_szStatusText[1][128];
  char m_szStatusBar[1][128];
  int m_iStatusValues[8];
  int m_bReparseString;
  float* m_pflNameColors[1];
} CHudStatusBar;

typedef struct {
  CHudBase base;
  int m_HUD_d_skull;
  int m_iDeathNoticeGap;
  int m_iDeathNoticeTop;
  int m_iDeathTextGap;
  int m_iDeathNoticeGapRight;
} CHudDeathNotice;

typedef struct {
  CHudBase base;
  cvar_t* m_HUD_saytext;
  cvar_t* m_HUD_saytext_time;
} CHudSayText;

typedef struct {
  CHudBase base;
  int m_fMenuDisplayed;
  int m_bitsValidSlots;
  float m_flShutoffTime;
  int m_fWaitingForMore;
} CHudMenu;

typedef struct {
  CHudBase base;
  int m_HUD_ammoicon;
  int m_iAmmoAmounts[4];
  float m_fFade;
} CHudAmmoSecondary;

typedef struct {
  CHudBase base;
} CHudTextMessage;

typedef struct {
  CHudBase base;
  int m_iCrossWidth;
  int m_bFlashOn;
  float m_tmNextFlash;
  icon_sprite_t m_IconList[4];
} CHudStatusIcons;

typedef struct {
  CHudBase base;
  int m_iAccount;
  int m_HUD_dollar;
  int m_HUD_minus;
  int m_HUD_plus;
  int m_iAccountDelta;
  float m_fFade;
  float m_fFadeFast;
  int m_bShowDelta;
  int m_iBlinkCount;
  float m_fBlinkTime;
} CHudAccountBalance;

typedef struct {
  CHudBase base;
  float m_flTimeEnd;
  int m_HUD_stopwatch;
  float m_fFade;
  float m_flNewPeriod;
  float m_flNextToggle;
  int m_bPanicColor;
  int m_closestRight;
} CHudRoundTimer;

typedef struct {
  CHudBase base;
  float m_tmEnd;
  float m_tmStart;
  float m_tmNewPeriod;
  float m_tmNewElapsed;
  int m_width;
  int m_height;
  int m_x0;
  int m_y0;
  int m_x1;
  int m_y1;
} CHudProgressBar;

typedef struct {
  CHudBase base;
  int m_fOn;
  int m_iAlpha;
  int m_iScopeTextureID;
} CHudNightVision;

typedef struct {
  CHudBase base;
  float m_flTimeEnd;
  int m_HUD_stopwatch;
  float m_fFade;
  float m_flNewPeriod;
  float m_flNextToggle;
  int m_bPanicColor;
  bool m_bTaskComplete;
  bool m_bCountdown;
  float m_flAlpha;
  float m_flFadeDelay;
  float m_flFadeStart;
} CHudCareerTaskTimer;

typedef struct {
  CHudBase base;
  HSPRITE m_hSprite;
  wrect_t m_rect;
  int m_alpha;
  float m_nextFlash;
  float m_flashInterval;
  int m_flashAlpha;
} CHudScenarioStatus;

typedef struct {
  CHudBase base;
  int m_iScopeTextureID;
  int m_iScopeNWTextureID;
  int m_iScopeNETextureID;
  int m_iScopeSWTextureID;
  int m_iScopeSETextureID;
} CHudSniperScope;

typedef struct {
  CHudBase base;
  int m_hudfont;
  float m_flVGUI2StringTime;
  wchar_t m_wCharBuf[512];
  float m_fR;
  float m_fG;
  float m_fB;
  int m_iX;
  int m_iY;
} CHudVGUI2Print;

typedef struct {
  void* m_pHudList;
  HSPRITE m_hsprLogo;
  int m_iLogo;
  client_sprite_t* m_pSpriteList;
  int m_iSpriteCount;
  int m_iSpriteCountAllRes;
  float m_flMouseSensitivity;
  int m_iConcussionEffect;
  HSPRITE m_hsprCursor;
  float m_flTime;
  float m_fOldTime;
  double m_flTimeDelta;
  Vector m_vecOrigin;
  Vector m_vecAngles;
  int m_iKeyBits;
  int m_iHideHUDDisplay;
  int m_iFOV;
  int m_Teamplay;
  int m_iRes;
  cvar_t* m_pCvarStealMouse;
  cvar_t* m_pCvarDraw;
  int m_PlayerFOV[64];
  int m_iFontHeight;
  int m_iFontEngineHeight;
  cvar_t* default_fov;
  HSPRITE* m_rghSprites;
  wrect_t* m_rgrcRects;
  char* m_rgszSpriteNames;
  CHudAmmo m_Ammo;
  CHudHealth m_Health;
  CHudSpectator m_Spectator;
  CHudGeiger m_Geiger;
  CHudBattery m_Battery;
  CHudTrain m_Train;
  CHudFlashlight m_Flash;
  CHudMessage m_Message;
  CHudStatusBar m_StatusBar;
  CHudDeathNotice m_DeathNotice;
  CHudSayText m_SayText;
  CHudMenu m_Menu;
  CHudAmmoSecondary m_AmmoSecondary;
  CHudTextMessage m_TextMessage;
  CHudStatusIcons m_StatusIcons;
  CHudAccountBalance m_accountBalance;
  CHudRoundTimer m_roundTimer;
  CHudProgressBar m_progressBar;
  CHudNightVision m_NightVision;
  CHudCareerTaskTimer m_careerTaskTimer;
  CHudScenarioStatus m_scenarioStatus;
  CHudSniperScope m_sniperScope;
  CHudVGUI2Print m_VGUI2Print;
  SCREENINFO_t m_scrinfo;
  int m_iWeaponBits;
  bool m_fPlayerDead;
  int m_iIntermission;
  int m_HUD_number_0;
  float m_flCheatCheckTime;
  float m_flExpensiveCheckTime;
  bool m_bRenderGunSmoke;
  float m_fGLTEXSORT;
  float m_flGLZMAX;
  bool m_bSoftwaremode;
  bool m_bShowTimer;
  bool m_autoBuyStringSent;
  bool m_rebuyStringSent;
  struct {
    int* _M_start;           // NOLINT(bugprone-reserved-identifier)
    int* _M_finish;          // NOLINT(bugprone-reserved-identifier)
    int* _M_end_of_storage;  // NOLINT(bugprone-reserved-identifier)
  } m_botVoiceEntities;
} CHud;
