#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MAXSTUDIOBONES 128

// the length of `gltextures`
#define MAX_GLTEXTURES 4800

#define STUDIO_INTERFACE_VERSION 1

enum {
  STUDIO_RENDER = 1U << 0U,
  STUDIO_EVENTS = 1U << 1U,
};

enum {
  kRenderNormal = 0,
  kRenderTransTexture = 2,
  kRenderTransAlpha = 4,
};

enum {
  kRenderFxNone = 0,
  kRenderFxPulseSlow,
  kRenderFxPulseFast,
  kRenderFxPulseSlowWide,
  kRenderFxPulseFastWide,
  kRenderFxFadeSlow,
  kRenderFxFadeFast,
  kRenderFxSolidSlow,
  kRenderFxSolidFast,
  kRenderFxStrobeSlow,
  kRenderFxStrobeFast,
  kRenderFxStrobeFaster,
  kRenderFxFlickerSlow,
  kRenderFxFlickerFast,
  kRenderFxNoDissipation,
  kRenderFxDistort,
  kRenderFxHologram,
  kRenderFxDeadPlayer,
  kRenderFxExplode,
  kRenderFxGlowShell,
  kRenderFxClampMinScale,
};

typedef struct alight_s alight_t;
typedef struct cache_user_s cache_user_t;
typedef struct client_sprite_s client_sprite_t;
typedef struct client_textmessage_s client_textmessage_t;
typedef struct cmdalias_s cmdalias_t;
typedef struct con_nprint_s con_nprint_t;
typedef struct dclipnode_s dclipnode_t;
typedef struct demo_api_s demo_api_t;
typedef struct dmodel_s dmodel_t;
typedef struct edict_s edict_t;
typedef struct efrag_s efrag_t;
typedef struct efx_api_s efx_api_t;
typedef struct event_api_s event_api_t;
typedef struct event_args_s event_args_t;
typedef struct IVoiceTweak_s IVoiceTweak_t;
typedef struct hull_s hull_t;
typedef struct kbutton_s kbutton_t;
typedef struct mleaf_s mleaf_t;
typedef struct medge_s medge_t;
typedef struct mnode_s mnode_t;
typedef struct mplane_s mplane_t;
typedef struct msurface_s msurface_t;
typedef struct mtexinfo_s mtexinfo_t;
typedef struct mvertex_s mvertex_t;
typedef struct net_response_s net_response_t;
typedef struct pmtrace_s pmtrace_t;
typedef struct rect_s wrect_t;
typedef struct screenfade_s screenfade_t;
typedef struct SCREENINFO_s SCREENINFO_t;
typedef struct sentenceEntry_s sentenceEntry_t;
typedef struct sequenceEntry_s sequenceEntry_t;
typedef struct tagPOINT tagPOINT_t;
typedef struct texture_s texture_t;
typedef struct trace_s trace_t;
typedef struct triangleapi_s triangleapi_t;

typedef unsigned char byte;
typedef int int32;
typedef int qboolean;
typedef float vec_t;
typedef vec_t vec3_t[3];
typedef void* HSPRITE;

typedef struct {
  unsigned char r;
  unsigned char g;
  unsigned char b;
} color24;

enum {
  IN_ATTACK = 1U << 0U,
  IN_JUMP = 1U << 1U,
  IN_DUCK = 1U << 2U,
  IN_FORWARD = 1U << 3U,
  IN_BACK = 1U << 4U,
  IN_USE = 1U << 5U,
  IN_CANCEL = 1U << 6U,
  IN_LEFT = 1U << 7U,
  IN_RIGHT = 1U << 8U,
  IN_MOVELEFT = 1U << 9U,
  IN_MOVERIGHT = 1U << 10U,
  IN_ATTACK2 = 1U << 11U,
  IN_RUN = 1U << 12U,
  IN_RELOAD = 1U << 13U,
  IN_ALT1 = 1U << 14U,
  IN_SCORE = 1U << 15U,
};

enum {
  FL_FLY = 1U << 0U,
  FL_SWIM = 1U << 1U,
  FL_CONVEYOR = 1U << 2U,
  FL_CLIENT = 1U << 3U,
  FL_INWATER = 1U << 4U,
  FL_MONSTER = 1U << 5U,
  FL_GODMODE = 1U << 6U,
  FL_NOTARGET = 1U << 7U,
  FL_SKIPLOCALHOST = 1U << 8U,
  FL_ONGROUND = 1U << 9U,
  FL_PARTIALGROUND = 1U << 10U,
  FL_WATERJUMP = 1U << 11U,
  FL_FROZEN = 1U << 12U,
  FL_FAKECLIENT = 1U << 13U,
  FL_DUCKING = 1U << 14U,
  FL_FLOAT = 1U << 15U,
  FL_GRAPHED = 1U << 16U,
  FL_IMMUNE_WATER = 1U << 17U,
  FL_IMMUNE_SLIME = 1U << 18U,
  FL_IMMUNE_LAVA = 1U << 19U,
  FL_PROXY = 1U << 20U,
  FL_ALWAYSTHINK = 1U << 21U,
  FL_BASEVELOCITY = 1U << 22U,
  FL_MONSTERCLIP = 1U << 23U,
  FL_ONTRAIN = 1U << 24U,
  FL_WORLDBRUSH = 1U << 25U,
  FL_SPECTATOR = 1U << 26U,
  FL_CUSTOMENTITY = 1U << 29U,
  FL_KILLME = 1U << 30U,
  FL_DORMANT = 1U << 31U,
};

enum {
  MOVETYPE_NONE = 0,
  MOVETYPE_WALK = 3,
  MOVETYPE_STEP = 4,
  MOVETYPE_FLY = 5,
  MOVETYPE_TOSS = 6,
  MOVETYPE_PUSH = 7,
  MOVETYPE_NOCLIP = 8,
  MOVETYPE_FLYMISSILE = 9,
  MOVETYPE_BOUNCE = 10,
  MOVETYPE_BOUNCEMISSILE = 11,
  MOVETYPE_FOLLOW = 12,
  MOVETYPE_PUSHSTEP = 13,
};

enum {
  PM_NORMAL = 0,
  PM_STUDIO_IGNORE = 1 << 0,  // NOLINT(hicpp-signed-bitwise)
  PM_STUDIO_BOX = 1 << 1,     // NOLINT(hicpp-signed-bitwise)
  PM_GLASS_IGNORE = 1 << 2,   // NOLINT(hicpp-signed-bitwise)
  PM_WORLD_ONLY = 1 << 3,     // NOLINT(hicpp-signed-bitwise)
};

// https://github.com/rehlds/rehlds/blob/8305936010ccd038af7665a17527df5c53965f58/rehlds/engine/pmovetst.cpp#L232-L252
// the `usehull` values for a standing player, a ducked one and a point, the engine names no
// constants for them
enum {
  PM_HULL_STAND = 0,
  PM_HULL_DUCK = 1,
  PM_HULL_POINT = 2,
};

// https://github.com/ValveSoftware/halflife/blob/b1b5cf5892918535619b2937bb927e46cb097ba1/engine/APIProxy.h#L75-L120
// the place of `HUD_Frame` among the client exports in the engine's `cl_funcs`
enum {
  CL_FUNCS_HUD_FRAME = 33,
};

// https://github.com/rehlds/rehlds/blob/8305936010ccd038af7665a17527df5c53965f58/rehlds/engine/sv_phys.cpp#L51
// the default `sv_stepsize`: the highest step player movement climbs without a jump
#define STEP_SIZE 18.0F

enum {
  ET_NORMAL = 0,
  ET_PLAYER = 1,
  ET_TEMPENTITY = 2,
  ET_BEAM = 3,
  ET_FRAGMENTED = 4,
};

// https://github.com/ValveSoftware/halflife/blob/b1b5cf5892918535619b2937bb927e46cb097ba1/common/beamdef.h#L32
// the beam flag that keeps a beam past its `die` time
#define FBEAM_FOREVER 0x80000000U

enum {
  SOLID_NOT = 0,
  SOLID_TRIGGER = 1,
  SOLID_BBOX = 2,
  SOLID_SLIDEBOX = 3,
  SOLID_BSP = 4,
};

typedef struct usercmd_s {
  short lerp_msec;
  byte msec;
  vec3_t viewangles;
  float forwardmove;
  float sidemove;
  float upmove;
  byte lightlevel;
  unsigned short buttons;
  byte impulse;
  byte weaponselect;
  int impact_index;
  vec3_t impact_position;
} usercmd_t;

typedef struct ref_params_s {
  vec3_t vieworg;
  vec3_t viewangles;
  vec3_t forward;
  vec3_t right;
  vec3_t up;
  float frametime;
  float time;
  int intermission;
  int paused;
  int spectator;
  int onground;
  int waterlevel;
  vec3_t simvel;
  vec3_t simorg;
  vec3_t viewheight;
  float idealpitch;
  vec3_t cl_viewangles;
  int health;
  vec3_t crosshairangle;
  float viewsize;
  vec3_t punchangle;
  int maxclients;
  int viewentity;
  int playernum;
  int max_entities;
  int demoplayback;
  int hardware;
  int smoothing;
  usercmd_t* cmd;
  struct movevars_s* movevars;
  int viewport[4];
  int nextView;
  int onlyClientDraw;
} ref_params_t;

struct mplane_s {
  vec3_t normal;
  float dist;
  byte type;
  byte signbits;
  byte pad[2];
};

struct mleaf_s {
  int contents;
  int visframe;
  float minmaxs[6];
  mnode_t* parent;
  byte* compressed_vis;
  efrag_t* efrags;
  msurface_t** firstmarksurface;
  int nummarksurfaces;
  int key;
  byte ambient_sound_level[4];
};

struct rect_s {
  int left;
  int right;
  int top;
  int bottom;
};

struct client_textmessage_s {
  int effect;
  byte r1;
  byte g1;
  byte b1;
  byte a1;
  byte r2;
  byte g2;
  byte b2;
  byte a2;
  float x;
  float y;
  float fadein;
  float fadeout;
  float holdtime;
  float fxtime;
  const char* pName;
  const char* pMessage;
};

struct screenfade_s {
  float fadeSpeed;
  float fadeEnd;
  float fadeTotalEnd;
  float fadeReset;
  byte fader;
  byte fadeg;
  byte fadeb;
  byte fadealpha;
  int fadeFlags;
};

struct SCREENINFO_s {
  int iSize;
  int iWidth;
  int iHeight;
  int iFlags;
  int iCharHeight;
  short charWidths[256];
};

typedef struct dlight_s {
  vec3_t origin;
  float radius;
  color24 color;
  float die;
  float decay;
  float minlight;
  int key;
  qboolean dark;
} dlight_t;

typedef enum {
  pt_static,
  pt_grav,
  pt_slowgrav,
  pt_fire,
  pt_explode,
  pt_explode2,
  pt_blob,
  pt_blob2,
  pt_vox_slowgrav,
  pt_vox_grav,
  pt_clientcustom,
} ptype_t;

typedef struct particle_s particle_t;
typedef struct beam_s BEAM;
typedef struct tempent_s TEMPENTITY;

struct particle_s {
  vec3_t org;
  short color;
  short packedColor;
  particle_t* next;
  vec3_t vel;
  float ramp;
  float die;
  ptype_t type;
  void (*deathfunc)(particle_t* particle);
  void (*callback)(particle_t* particle, float frametime);
  unsigned char context;
};

struct beam_s {
  BEAM* next;
  int type;
  int flags;
  vec3_t source;
  vec3_t target;
  vec3_t delta;
  float t;
  float freq;
  float die;
  float width;
  float amplitude;
  float r;
  float g;
  float b;
  float brightness;
  float speed;
  float frameRate;
  float frame;
  int segments;
  int startEntity;
  int endEntity;
  int modelIndex;
  int frameCount;
  struct model_s* pFollowModel;
  particle_t* particles;
};

typedef void (*net_api_response_func_t)(struct net_response_s*);
typedef int (*pfnUserMsgHook)(const char*, int, void*);

enum {
  FCVAR_ARCHIVE = 1U << 0U,
};

// https://github.com/rehlds/rehlds/blob/8305936010ccd038af7665a17527df5c53965f58/rehlds/public/rehlds/cmd_rehlds.h#L33-L39
// what `GetFirstCmdFunctionHandle` and `GetNextCmdFunctionHandle` hand out
typedef struct cmd_function_s {
  struct cmd_function_s* next;
  const char* name;
  void (*function)(void);
  int flags;
} cmd_function_t;

typedef struct cvar_s {
  char* name;
  char* string;
  int flags;
  float value;
  struct cvar_s* next;
} cvar_t;

typedef struct {
  int bone;
  int group;
  float bbmin[3];
  float bbmax[3];
} mstudiobbox_t;

typedef struct {
  char label[32];
  float fps;
  int flags;
  int activity;
  int actweight;
  int numevents;
  int eventindex;
  int numframes;
  int numpivots;
  int pivotindex;
  int motiontype;
  int motionbone;
  vec3_t linearmovement;
  int automoveposindex;
  int automoveangleindex;
  vec3_t bbmin;
  vec3_t bbmax;
  int numblends;
  int animindex;
  int blendtype[2];
  float blendstart[2];
  float blendend[2];
  int blendparent;
  int seqgroup;
  int entrynode;
  int exitnode;
  int nodeflags;
  int nextseq;
} mstudioseqdesc_t;

typedef struct {
  int id;
  int version;
  char name[64];
  int length;
  float eyeposition[3];
  float min[3];
  float max[3];
  float bbmin[3];
  float bbmax[3];
  int flags;
  int numbones;
  int boneindex;
  int numbonecontrollers;
  int bonecontrollerindex;
  int numhitboxes;
  int hitboxindex;
  int numseq;
  int seqindex;
  int numseqgroups;
  int seqgroupindex;
  int numtextures;
  int textureindex;
  int texturedataindex;
  int numskinref;
  int numskinfamilies;
  int skinindex;
  int numbodyparts;
  int bodypartindex;
  int numattachments;
  int attachmentindex;
  int soundtable;
  int soundindex;
  int soundgroups;
  int soundgroupindex;
  int numtransitions;
  int transitionindex;
} studiohdr_t;

typedef struct entity_state_s {
  int entityType;
  int number;
  float msg_time;
  int messagenum;
  float origin[3];
  float angles[3];
  int modelindex;
  int sequence;
  float frame;
  int colormap;
  short int skin;
  short int solid;
  int effects;
  float scale;
  unsigned char eflags;
  int rendermode;
  int renderamt;

  struct {
    unsigned char r;
    unsigned char g;
    unsigned char b;
  } rendercolor;

  int renderfx;
  int movetype;
  float animtime;
  float framerate;
  int body;
  unsigned char controller[4];
  unsigned char blending[4];
  float velocity[3];
  float mins[3];
  float maxs[3];
  int aiment;
  int owner;
  float friction;
  float gravity;
  int team;
  int playerclass;
  int health;
  qboolean spectator;
  int weaponmodel;
  int gaitsequence;
  float basevelocity[3];
  int usehull;
  int oldbuttons;
  int onground;
  int iStepLeft;
  float flFallVelocity;
  float fov;
  int weaponanim;
  float startpos[3];
  float endpos[3];
  float impacttime;
  float starttime;
  int iuser1;
  int iuser2;
  int iuser3;
  int iuser4;
  float fuser1;
  float fuser2;
  float fuser3;
  float fuser4;
  float vuser1[3];
  float vuser2[3];
  float vuser3[3];
  float vuser4[3];
} entity_state_t;

typedef struct weapon_data_s {
  int m_iId;
  int m_iClip;
  float m_flNextPrimaryAttack;
  float m_flNextSecondaryAttack;
  float m_flTimeWeaponIdle;
  int m_fInReload;
  int m_fInSpecialReload;
  float m_flNextReload;
  float m_flPumpTime;
  float m_fReloadTime;
  float m_fAimedDamage;
  float m_fNextAimBonus;
  int m_fInZoom;
  int m_iWeaponState;
  int iuser1;
  int iuser2;
  int iuser3;
  int iuser4;
  float fuser1;
  float fuser2;
  float fuser3;
  float fuser4;
} weapon_data_t;

typedef struct clientdata_s {
  vec3_t origin;
  vec3_t velocity;
  int viewmodel;
  vec3_t punchangle;
  int flags;
  int waterlevel;
  int watertype;
  vec3_t view_ofs;
  float health;
  int bInDuck;
  int weapons;
  int flTimeStepSound;
  int flDuckTime;
  int flSwimTime;
  int waterjumptime;
  float maxspeed;
  float fov;
  int weaponanim;
  int m_iId;
  int ammo_shells;
  int ammo_nails;
  int ammo_cells;
  int ammo_rockets;
  float m_flNextAttack;
  int tfstate;
  int pushmsec;
  int deadflag;
  char physinfo[256];
  int iuser1;
  int iuser2;
  int iuser3;
  int iuser4;
  float fuser1;
  float fuser2;
  float fuser3;
  float fuser4;
  vec3_t vuser1;
  vec3_t vuser2;
  vec3_t vuser3;
  vec3_t vuser4;
} clientdata_t;

typedef struct local_state_s {
  entity_state_t playerstate;
  clientdata_t client;
  weapon_data_t weapondata[64];
} local_state_t;

typedef struct resource_s {
  char szFileName[64];

  enum {
    t_sound = 0,
    t_skin = 1,
    t_model = 2,
    t_decal = 3,
    t_generic = 4,
    t_eventscript = 5,
    t_world = 6,
  } type;

  int nIndex;
  int nDownloadSize;
  unsigned char ucFlags;
  unsigned char rgucMD5_hash[16];
  unsigned char playernum;
  unsigned char rguc_reserved[32];
  struct resource_s* pNext;
  struct resource_s* pPrev;
} resource_t;

typedef enum {
  NA_IP = 3
} netadrtype_t;

typedef struct netadr_s {
  netadrtype_t type;
  unsigned char ip[4];
  unsigned char ipx[10];
  unsigned short port;
} netadr_t;

typedef struct net_status_s {
  int connected;
  netadr_t local_address;
  netadr_t remote_address;
  int packet_loss;
  double latency;
  double connection_time;
  double rate;
} net_status_t;

typedef struct net_api_s {
  void (*InitNetworking)(void);
  void (*Status)(struct net_status_s*);
  void (*SendRequest)(int, int, int, double, struct netadr_s*, net_api_response_func_t);
  void (*CancelRequest)(int);
  void (*CancelAllRequests)(void);
  char* (*AdrToString)(struct netadr_s*);
  int (*CompareAdr)(struct netadr_s*, struct netadr_s*);
  int (*StringToAdr)(char*, struct netadr_s*);
  const char* (*ValueForKey)(const char*, const char*);
  void (*RemoveKey)(char*, const char*);
  void (*SetValueForKey)(char*, const char*, const char*, int);
} net_api_t;

typedef struct model_s {
  char name[64];

  enum {
    NL_PRESENT = 0,
    NL_NEEDS_LOADED = 1,
    NL_UNREFERENCED = 2,
    NL_CLIENT = 3,
  } needload;

  enum {
    mod_brush = 0,
    mod_sprite = 1,
    mod_alias = 2,
    mod_studio = 3,
  } type;

  int numframes;

  enum {
    ST_SYNC = 0,
    ST_RAND = 1,
  } synctype;

  int flags;
  float mins[3];
  float maxs[3];
  float radius;
  int firstmodelsurface;
  int nummodelsurfaces;
  int numsubmodels;
  dmodel_t* submodels;
  int numplanes;
  mplane_t* planes;
  int numleafs;
  mleaf_t* leafs;
  int numvertexes;
  mvertex_t* vertexes;
  int numedges;
  medge_t* edges;
  int numnodes;
  mnode_t* nodes;
  int numtexinfo;
  mtexinfo_t* texinfo;
  int numsurfaces;
  msurface_t* surfaces;
  int numsurfedges;
  int* surfedges;
  int numclipnodes;
  dclipnode_t* clipnodes;
  int nummarksurfaces;
  msurface_t** marksurfaces;

  struct hull_s {
    dclipnode_t* clipnodes;
    mplane_t* planes;
    int firstclipnode;
    int lastclipnode;
    float clip_mins[3];
    float clip_maxs[3];
  } hulls[4];

  int numtextures;
  texture_t** textures;
  byte* visdata;
  color24* lightdata;
  char* entities;

  struct cache_user_s {
    void* data;
  } cache;
} model_t;

typedef struct gltexture_s {
  unsigned int texnum;
  short servercount;
  short paletteIndex;
  int width;
  int height;
  qboolean mipmap;
  char identifier[64];
} gltexture_t;

typedef struct player_info_s {
  int userid;
  char userinfo[256];
  char name[32];
  int spectator;
  int ping;
  int packet_loss;
  char model[64];
  int topcolor;
  int bottomcolor;
  int renderframe;
  int gaitsequence;
  float gaitframe;
  float gaityaw;
  float prevgaitorigin[3];

  struct customization_s {
    qboolean bInUse;
    struct resource_s resource;
    qboolean bTranslated;
    int nUserData1;
    int nUserData2;
    void* pInfo;
    void* pBuffer;
    struct customization_s* pNext;
  } customdata;

  char hashedcdkey[16];
  long long unsigned int m_nSteamID;
} player_info_t;

typedef struct cl_entity_s {
  int index;
  qboolean player;
  struct entity_state_s baseline;
  struct entity_state_s prevstate;
  struct entity_state_s curstate;
  int current_position;

  struct {
    float animtime;
    float origin[3];
    float angles[3];
  } ph[64];

  struct {
    unsigned char mouthopen;
    unsigned char sndcount;
    int sndavg;
  } mouth;

  struct {
    float prevanimtime;
    float sequencetime;
    unsigned char prevseqblending[2];
    float prevorigin[3];
    float prevangles[3];
    int prevsequence;
    float prevframe;
    unsigned char prevcontroller[4];
    unsigned char prevblending[2];
  } latched;

  float lastmove;
  float origin[3];
  float angles[3];
  float attachment[4][3];
  int trivial_accept;
  struct model_s* model;
  struct efrag_s* efrag;
  struct mnode_s* topnode;
  float syncbase;
  int visframe;

  struct {
    unsigned int r;
    unsigned int g;
    unsigned int b;
    unsigned int a;
  } cvFloorColor;
} cl_entity_t;

typedef struct {
  vec3_t normal;
  float dist;
} pmplane_t;

struct pmtrace_s {
  qboolean allsolid;
  qboolean startsolid;
  qboolean inopen;
  qboolean inwater;
  float fraction;
  vec3_t endpos;
  pmplane_t plane;
  int ent;
  vec3_t deltavelocity;
  int hitgroup;
};

// https://github.com/ValveSoftware/halflife/blob/b1b5cf5892918535619b2937bb927e46cb097ba1/pm_shared/pm_defs.h#L21-L22
enum {
  MAX_PHYSENTS = 600,
  MAX_MOVEENTS = 64,
  MAX_PHYSINFO_STRING = 256,
};

// https://github.com/ValveSoftware/halflife/blob/b1b5cf5892918535619b2937bb927e46cb097ba1/pm_shared/pm_defs.h#L37-L86
typedef struct physent_s {
  char name[32];
  int player;
  vec3_t origin;
  struct model_s* model;
  struct model_s* studiomodel;
  vec3_t mins;
  vec3_t maxs;
  int info;
  vec3_t angles;
  int solid;
  int skin;
  int rendermode;
  float frame;
  int sequence;
  byte controller[4];
  byte blending[2];
  int movetype;
  int takedamage;
  int blooddecal;
  int team;
  int classnumber;
  int iuser1;
  int iuser2;
  int iuser3;
  int iuser4;
  float fuser1;
  float fuser2;
  float fuser3;
  float fuser4;
  vec3_t vuser1;
  vec3_t vuser2;
  vec3_t vuser3;
  vec3_t vuser4;
} physent_t;

// https://github.com/ValveSoftware/halflife/blob/b1b5cf5892918535619b2937bb927e46cb097ba1/pm_shared/pm_defs.h#L89-L224
typedef struct playermove_s {
  int player_index;
  qboolean server;
  qboolean multiplayer;
  float time;
  float frametime;
  vec3_t forward;
  vec3_t right;
  vec3_t up;
  vec3_t origin;
  vec3_t angles;
  vec3_t oldangles;
  vec3_t velocity;
  vec3_t movedir;
  vec3_t basevelocity;
  vec3_t view_ofs;
  float flDuckTime;
  qboolean bInDuck;
  int flTimeStepSound;
  int iStepLeft;
  float flFallVelocity;
  vec3_t punchangle;
  float flSwimTime;
  float flNextPrimaryAttack;
  int effects;
  int flags;
  int usehull;
  float gravity;
  float friction;
  int oldbuttons;
  float waterjumptime;
  qboolean dead;
  int deadflag;
  int spectator;
  int movetype;
  int onground;
  int waterlevel;
  int watertype;
  int oldwaterlevel;
  char sztexturename[256];
  char chtexturetype;
  float maxspeed;
  float clientmaxspeed;
  int iuser1;
  int iuser2;
  int iuser3;
  int iuser4;
  float fuser1;
  float fuser2;
  float fuser3;
  float fuser4;
  vec3_t vuser1;
  vec3_t vuser2;
  vec3_t vuser3;
  vec3_t vuser4;
  int numphysent;
  physent_t physents[MAX_PHYSENTS];
  int nummoveent;
  physent_t moveents[MAX_MOVEENTS];
  int numvisent;
  physent_t visents[MAX_PHYSENTS];
  usercmd_t cmd;
  int numtouch;
  pmtrace_t touchindex[MAX_PHYSENTS];
  char physinfo[MAX_PHYSINFO_STRING];
  struct movevars_s* movevars;
  vec3_t player_mins[4];
  vec3_t player_maxs[4];
  const char* (*PM_Info_ValueForKey)(const char* s, const char* key);
  void (*PM_Particle)(float* origin, int color, float life, int zpos, int zvel);
  int (*PM_TestPlayerPosition)(float* pos, pmtrace_t* ptrace);
  void (*Con_NPrintf)(int idx, char* fmt, ...);
  void (*Con_DPrintf)(char* fmt, ...);
  void (*Con_Printf)(char* fmt, ...);
  double (*Sys_FloatTime)(void);
  void (*PM_StuckTouch)(int hitent, pmtrace_t* ptraceresult);
  int (*PM_PointContents)(float* p, int* truecontents);
  int (*PM_TruePointContents)(float* p);
  int (*PM_HullPointContents)(hull_t* hull, int num, float* p);
  pmtrace_t (*PM_PlayerTrace)(float* start, float* end, int traceFlags, int ignore_pe);
  struct pmtrace_s* (*PM_TraceLine)(float* start, float* end, int flags, int usehulll,
                                    int ignore_pe);
  int (*RandomLong)(int lLow, int lHigh);
  float (*RandomFloat)(float flLow, float flHigh);
  int (*PM_GetModelType)(struct model_s* mod);
  void (*PM_GetModelBounds)(struct model_s* mod, float* mins, float* maxs);
  void* (*PM_HullForBsp)(physent_t* pe, float* offset);
  float (*PM_TraceModel)(physent_t* pEnt, float* start, float* end, trace_t* trace);
  int (*COM_FileSize)(char* filename);
  byte* (*COM_LoadFile)(char* path, int usehunk, int* pLength);
  void (*COM_FreeFile)(void* buffer);
  char* (*memfgets)(byte* pMemFile, int fileSize, int* pFilePos, char* pBuffer, int bufferSize);
  qboolean runfuncs;
  void (*PM_PlaySound)(int channel, const char* sample, float volume, float attenuation, int fFlags,
                       int pitch);
  const char* (*PM_TraceTexture)(int ground, float* vstart, float* vend);
  void (*PM_PlaybackEventFull)(int flags, int clientindex, unsigned short eventindex, float delay,
                               float* origin, float* angles, float fparam1, float fparam2,
                               int iparam1, int iparam2, int bparam1, int bparam2);
  pmtrace_t (*PM_PlayerTraceEx)(float* start, float* end, int traceFlags,
                                int (*pfnIgnore)(physent_t* pe));
  int (*PM_TestPlayerPositionEx)(float* pos, pmtrace_t* ptrace, int (*pfnIgnore)(physent_t* pe));
  struct pmtrace_s* (*PM_TraceLineEx)(float* start, float* end, int flags, int usehulll,
                                      int (*pfnIgnore)(physent_t* pe));
} playermove_t;

struct tempent_s {
  int flags;
  float die;
  float frameMax;
  float x;
  float y;
  float z;
  float fadeSpeed;
  float bounceFactor;
  int hitSound;
  void (*hitcallback)(TEMPENTITY* ent, struct pmtrace_s* ptr);
  void (*callback)(TEMPENTITY* ent, float frametime, float currenttime);
  TEMPENTITY* next;
  int priority;
  short clientIndex;
  vec3_t tentOffset;
  cl_entity_t entity;
};

struct efx_api_s {
  particle_t* (*R_AllocParticle)(void (*callback)(particle_t* particle, float frametime));
  void (*R_BlobExplosion)(float* org);
  void (*R_Blood)(float* org, float* dir, int pcolor, int speed);
  void (*R_BloodSprite)(float* org, int colorindex, int modelIndex, int modelIndex2, float size);
  void (*R_BloodStream)(float* org, float* dir, int pcolor, int speed);
  void (*R_BreakModel)(float* pos, float* size, float* dir, float random, float life, int count,
                       int modelIndex, char flags);
  void (*R_Bubbles)(float* mins, float* maxs, float height, int modelIndex, int count, float speed);
  void (*R_BubbleTrail)(float* start, float* end, float height, int modelIndex, int count,
                        float speed);
  void (*R_BulletImpactParticles)(float* pos);
  void (*R_EntityParticles)(struct cl_entity_s* ent);
  void (*R_Explosion)(float* pos, int model, float scale, float framerate, int flags);
  void (*R_FizzEffect)(struct cl_entity_s* pent, int modelIndex, int density);
  void (*R_FireField)(float* org, int radius, int modelIndex, int count, int flags, float life);
  void (*R_FlickerParticles)(float* org);
  void (*R_FunnelSprite)(float* org, int modelIndex, int reverse);
  void (*R_Implosion)(float* end, float radius, int count, float life);
  void (*R_LargeFunnel)(float* org, int reverse);
  void (*R_LavaSplash)(float* org);
  void (*R_MultiGunshot)(float* org, float* dir, float* noise, int count, int decalCount,
                         int* decalIndices);
  void (*R_MuzzleFlash)(float* pos1, int type);
  void (*R_ParticleBox)(float* mins, float* maxs, unsigned char r, unsigned char g, unsigned char b,
                        float life);
  void (*R_ParticleBurst)(float* pos, int size, int color, float life);
  void (*R_ParticleExplosion)(float* org);
  void (*R_ParticleExplosion2)(float* org, int colorStart, int colorLength);
  void (*R_ParticleLine)(float* start, float* end, unsigned char r, unsigned char g,
                         unsigned char b, float life);
  void (*R_PlayerSprites)(int client, int modelIndex, int count, int size);
  void (*R_Projectile)(float* origin, float* velocity, int modelIndex, int life, int owner,
                       void (*hitcallback)(TEMPENTITY* ent, struct pmtrace_s* ptr));
  void (*R_RicochetSound)(float* pos);
  void (*R_RicochetSprite)(float* pos, struct model_s* pmodel, float duration, float scale);
  void (*R_RocketFlare)(float* pos);
  void (*R_RocketTrail)(float* start, float* end, int type);
  void (*R_RunParticleEffect)(float* org, float* dir, int color, int count);
  void (*R_ShowLine)(float* start, float* end);
  void (*R_SparkEffect)(float* pos, int count, int velocityMin, int velocityMax);
  void (*R_SparkShower)(float* pos);
  void (*R_SparkStreaks)(float* pos, int count, int velocityMin, int velocityMax);
  void (*R_Spray)(float* pos, float* dir, int modelIndex, int count, int speed, int spread,
                  int rendermode);
  void (*R_Sprite_Explode)(TEMPENTITY* pTemp, float scale, int flags);
  void (*R_Sprite_Smoke)(TEMPENTITY* pTemp, float scale);
  void (*R_Sprite_Spray)(float* pos, float* dir, int modelIndex, int count, int speed, int iRand);
  void (*R_Sprite_Trail)(int type, float* start, float* end, int modelIndex, int count, float life,
                         float size, float amplitude, int renderamt, float speed);
  void (*R_Sprite_WallPuff)(TEMPENTITY* pTemp, float scale);
  void (*R_StreakSplash)(float* pos, float* dir, int color, int count, float speed, int velocityMin,
                         int velocityMax);
  void (*R_TracerEffect)(float* start, float* end);
  void (*R_UserTracerParticle)(float* org, float* vel, float life, int colorIndex, float length,
                               unsigned char deathcontext, void (*deathfunc)(particle_t* particle));
  particle_t* (*R_TracerParticles)(float* org, float* vel, float life);
  void (*R_TeleportSplash)(float* org);
  void (*R_TempSphereModel)(float* pos, float speed, float life, int count, int modelIndex);
  TEMPENTITY* (*R_TempModel)(float* pos, float* dir, float* angles, float life, int modelIndex,
                             int soundtype);
  TEMPENTITY* (*R_DefaultSprite)(float* pos, int spriteIndex, float framerate);
  TEMPENTITY* (*R_TempSprite)(float* pos, float* dir, float scale, int modelIndex, int rendermode,
                              int renderfx, float a, float life, int flags);
  int (*Draw_DecalIndex)(int id);
  int (*Draw_DecalIndexFromName)(char* name);
  void (*R_DecalShoot)(int textureIndex, int entity, int modelIndex, float* position, int flags);
  void (*R_AttachTentToPlayer)(int client, int modelIndex, float zoffset, float life);
  void (*R_KillAttachedTents)(int client);
  BEAM* (*R_BeamCirclePoints)(int type, float* start, float* end, int modelIndex, float life,
                              float width, float amplitude, float brightness, float speed,
                              int startFrame, float framerate, float r, float g, float b);
  BEAM* (*R_BeamEntPoint)(int startEnt, float* end, int modelIndex, float life, float width,
                          float amplitude, float brightness, float speed, int startFrame,
                          float framerate, float r, float g, float b);
  BEAM* (*R_BeamEnts)(int startEnt, int endEnt, int modelIndex, float life, float width,
                      float amplitude, float brightness, float speed, int startFrame,
                      float framerate, float r, float g, float b);
  BEAM* (*R_BeamFollow)(int startEnt, int modelIndex, float life, float width, float r, float g,
                        float b, float brightness);
  void (*R_BeamKill)(int deadEntity);
  BEAM* (*R_BeamLightning)(float* start, float* end, int modelIndex, float life, float width,
                           float amplitude, float brightness, float speed);
  BEAM* (*R_BeamPoints)(float* start, float* end, int modelIndex, float life, float width,
                        float amplitude, float brightness, float speed, int startFrame,
                        float framerate, float r, float g, float b);
  BEAM* (*R_BeamRing)(int startEnt, int endEnt, int modelIndex, float life, float width,
                      float amplitude, float brightness, float speed, int startFrame,
                      float framerate, float r, float g, float b);
  dlight_t* (*CL_AllocDlight)(int key);
  dlight_t* (*CL_AllocElight)(int key);
  TEMPENTITY* (*CL_TempEntAlloc)(float* org, struct model_s* model);
  TEMPENTITY* (*CL_TempEntAllocNoModel)(float* org);
  TEMPENTITY* (*CL_TempEntAllocHigh)(float* org, struct model_s* model);
  TEMPENTITY* (*CL_TentEntAllocCustom)(float* origin, struct model_s* model, int high,
                                       void (*callback)(TEMPENTITY* ent, float frametime,
                                                        float currenttime));
  void (*R_GetPackedColor)(short* packed, short color);
  short (*R_LookupColor)(unsigned char r, unsigned char g, unsigned char b);
  void (*R_DecalRemoveAll)(int textureIndex);
  void (*R_FireCustomDecal)(int textureIndex, int entity, int modelIndex, float* position,
                            int flags, float scale);
};

struct event_api_s {
  int version;
  void (*EV_PlaySound)(int ent, float* origin, int channel, const char* sample, float volume,
                       float attenuation, int fFlags, int pitch);
  void (*EV_StopSound)(int ent, int channel, const char* sample);
  int (*EV_FindModelIndex)(const char* pmodel);
  int (*EV_IsLocal)(int playernum);
  int (*EV_LocalPlayerDucking)(void);
  void (*EV_LocalPlayerViewheight)(float* viewheight);
  void (*EV_LocalPlayerBounds)(int hull, float* mins, float* maxs);
  int (*EV_IndexFromTrace)(struct pmtrace_s* pTrace);
  struct physent_s* (*EV_GetPhysent)(int idx);
  void (*EV_SetUpPlayerPrediction)(int dopred, int bIncludeLocalClient);
  void (*EV_PushPMStates)(void);
  void (*EV_PopPMStates)(void);
  void (*EV_SetSolidPlayers)(int playernum);
  void (*EV_SetTraceHull)(int hull);
  void (*EV_PlayerTrace)(float* start, float* end, int traceFlags, int ignore_pe,
                         struct pmtrace_s* tr);
  void (*EV_WeaponAnimation)(int sequence, int body);
  unsigned short (*EV_PrecacheEvent)(int type, const char* psz);
  void (*EV_PlaybackEvent)(int flags, const struct edict_s* pInvoker, unsigned short eventindex,
                           float delay, float* origin, float* angles, float fparam1, float fparam2,
                           int iparam1, int iparam2, int bparam1, int bparam2);
  const char* (*EV_TraceTexture)(int ground, float* vstart, float* vend);
  void (*EV_StopAllSounds)(int entnum, int entchannel);
  void (*EV_KillEvents)(int entnum, const char* eventname);
};

typedef struct hud_player_info_s {
  char* name;
  short ping;
  byte thisplayer;
  byte spectator;
  byte packetloss;
  char* model;
  short topcolor;
  short bottomcolor;
  uint64_t m_nSteamID;
} hud_player_info_t;

typedef struct cl_enginefuncs_s {
  HSPRITE (*pfnSPR_Load)(const char*);
  int (*pfnSPR_Frames)(HSPRITE);
  int (*pfnSPR_Height)(HSPRITE, int);
  int (*pfnSPR_Width)(HSPRITE, int);
  void (*pfnSPR_Set)(HSPRITE, int, int, int);
  void (*pfnSPR_Draw)(int, int, int, const struct rect_s*);
  void (*pfnSPR_DrawHoles)(int, int, int, const struct rect_s*);
  void (*pfnSPR_DrawAdditive)(int, int, int, const struct rect_s*);
  void (*pfnSPR_EnableScissor)(int, int, int, int);
  void (*pfnSPR_DisableScissor)(void);
  struct client_sprite_s* (*pfnSPR_GetList)(char*, int*);
  void (*pfnFillRGBA)(int, int, int, int, int, int, int, int);
  int (*pfnGetScreenInfo)(struct SCREENINFO_s*);
  void (*pfnSetCrosshair)(HSPRITE, wrect_t, int, int, int);
  struct cvar_s* (*pfnRegisterVariable)(char*, char*, int);
  float (*pfnGetCvarFloat)(char*);
  char* (*pfnGetCvarString)(char*);
  int (*pfnAddCommand)(char*, void (*)(void));
  int (*pfnHookUserMsg)(char*, pfnUserMsgHook);
  int (*pfnServerCmd)(char*);
  int (*pfnClientCmd)(char*);
  void (*pfnGetPlayerInfo)(int, struct hud_player_info_s*);
  void (*pfnPlaySoundByName)(char*, float);
  void (*pfnPlaySoundByIndex)(int, float);
  void (*pfnAngleVectors)(const float*, float*, float*, float*);
  struct client_textmessage_s* (*pfnTextMessageGet)(const char*);
  int (*pfnDrawCharacter)(int, int, int, int, int, int);
  int (*pfnDrawConsoleString)(int, int, char*);
  void (*pfnDrawSetTextColor)(float, float, float);
  void (*pfnDrawConsoleStringLen)(const char*, int*, int*);
  void (*pfnConsolePrint)(const char*);
  void (*pfnCenterPrint)(const char*);
  int (*GetWindowCenterX)(void);
  int (*GetWindowCenterY)(void);
  void (*GetViewAngles)(float*);
  void (*SetViewAngles)(float*);
  int (*GetMaxClients)(void);
  void (*Cvar_SetValue)(char*, float);
  int (*Cmd_Argc)(void);
  char* (*Cmd_Argv)(int);
  void (*Con_Printf)(char*, ...);
  void (*Con_DPrintf)(char*, ...);
  void (*Con_NPrintf)(int, char*, ...);
  void (*Con_NXPrintf)(struct con_nprint_s*, char*, ...);
  const char* (*PhysInfo_ValueForKey)(const char*);
  const char* (*ServerInfo_ValueForKey)(const char*);
  float (*GetClientMaxspeed)(void);
  int (*CheckParm)(char*, char**);
  void (*Key_Event)(int, int);
  void (*GetMousePosition)(int*, int*);
  int (*IsNoClipping)(void);
  struct cl_entity_s* (*GetLocalPlayer)(void);
  struct cl_entity_s* (*GetViewModel)(void);
  struct cl_entity_s* (*GetEntityByIndex)(int);
  float (*GetClientTime)(void);
  void (*V_CalcShake)(void);
  void (*V_ApplyShake)(float*, float*, float);
  int (*PM_PointContents)(float*, int*);
  int (*PM_WaterEntity)(float*);
  struct pmtrace_s* (*PM_TraceLine)(float*, float*, int, int, int);
  struct model_s* (*CL_LoadModel)(const char*, int*);
  int (*CL_CreateVisibleEntity)(int, struct cl_entity_s*);
  const struct model_s* (*GetSpritePointer)(HSPRITE);
  void (*pfnPlaySoundByNameAtLocation)(char*, float, float*);
  short unsigned int (*pfnPrecacheEvent)(int, const char*);
  void (*pfnPlaybackEvent)(int, const struct edict_s*, short unsigned int, float, float*, float*,
                           float, float, int, int, int, int);
  void (*pfnWeaponAnim)(int, int);
  float (*pfnRandomFloat)(float, float);
  int32 (*pfnRandomLong)(int32, int32);
  void (*pfnHookEvent)(char*, void (*)(struct event_args_s*));
  int (*Con_IsVisible)(void);
  const char* (*pfnGetGameDirectory)(void);
  struct cvar_s* (*pfnGetCvarPointer)(const char*);
  const char* (*Key_LookupBinding)(const char*);
  const char* (*pfnGetLevelName)(void);
  void (*pfnGetScreenFade)(struct screenfade_s*);
  void (*pfnSetScreenFade)(struct screenfade_s*);
  void* (*VGui_GetPanel)(void);
  void (*VGui_ViewportPaintBackground)(int*);
  byte* (*COM_LoadFile)(char*, int, int*);
  char* (*COM_ParseFile)(char*, char*);
  void (*COM_FreeFile)(void*);
  struct triangleapi_s* pTriAPI;
  struct efx_api_s* pEfxAPI;
  struct event_api_s* pEventAPI;
  struct demo_api_s* pDemoAPI;
  struct net_api_s* pNetAPI;
  struct IVoiceTweak_s* pVoiceTweak;
  int (*IsSpectateOnly)(void);
  struct model_s* (*LoadMapSprite)(const char*);
  void (*COM_AddAppDirectoryToSearchPath)(const char*, const char*);
  int (*COM_ExpandFilename)(const char*, char*, int);
  const char* (*PlayerInfo_ValueForKey)(int, const char*);
  void (*PlayerInfo_SetValueForKey)(const char*, const char*);
  qboolean (*GetPlayerUniqueID)(int, char*);
  int (*GetTrackerIDForPlayer)(int);
  int (*GetPlayerForTrackerID)(int);
  int (*pfnServerCmdUnreliable)(char*);
  void (*pfnGetMousePos)(struct tagPOINT*);
  void (*pfnSetMousePos)(int, int);
  void (*pfnSetMouseEnable)(qboolean);
  struct cvar_s* (*GetFirstCvarPtr)(void);
  unsigned int (*GetFirstCmdFunctionHandle)(void);
  unsigned int (*GetNextCmdFunctionHandle)(unsigned int);
  const char* (*GetCmdFunctionName)(unsigned int);
  float (*hudGetClientOldTime)(void);
  float (*hudGetServerGravityValue)(void);
  struct model_s* (*hudGetModelByIndex)(int);
  void (*pfnSetFilterMode)(int);
  void (*pfnSetFilterColor)(float, float, float);
  void (*pfnSetFilterBrightness)(float);
  sequenceEntry_t* (*pfnSequenceGet)(const char*, const char*);
  void (*pfnSPR_DrawGeneric)(int, int, int, const struct rect_s*, int, int, int, int);
  sentenceEntry_t* (*pfnSequencePickSentence)(const char*, int, int*);
  int (*pfnDrawString)(int, int, const char*, int, int, int);
  int (*pfnDrawStringReverse)(int, int, const char*, int, int, int);
  const char* (*LocalPlayerInfo_ValueForKey)(const char*);
  int (*pfnVGUI2DrawCharacter)(int, int, int, unsigned int);
  int (*pfnVGUI2DrawCharacterAdd)(int, int, int, int, int, int, unsigned int);
  unsigned int (*COM_GetApproxWavePlayLength)(const char*);
  void* (*pfnGetCareerUI)(void);
  void (*Cvar_Set)(char*, char*);
  int (*pfnIsCareerMatch)(void);
  void (*pfnPlaySoundVoiceByName)(char*, float, int);
  void (*pfnPrimeMusicStream)(char*, int);
  double (*GetAbsoluteTime)(void);
  void (*pfnProcessTutorMessageDecayBuffer)(int*, int);
  void (*pfnConstructTutorMessageDecayBuffer)(int*, int);
  void (*pfnResetTutorMessageDecayData)(void);
  void (*pfnPlaySoundByNameAtPitch)(char*, float, int);
  void (*pfnFillRGBABlend)(int, int, int, int, int, int, int, int);
  int (*pfnGetAppID)(void);
  cmdalias_t* (*pfnGetAliasList)(void);
  void (*pfnVguiWrap2_GetMouseDelta)(int*, int*);
  int (*pfnFilteredClientCmd)(char*);
} cl_enginefunc_t;

typedef struct engine_studio_api_s {
  void* (*Mem_Calloc)(int, size_t);
  void* (*Cache_Check)(struct cache_user_s*);
  void (*LoadCacheFile)(char*, struct cache_user_s*);
  struct model_s* (*Mod_ForName)(const char*, int);
  void* (*Mod_Extradata)(struct model_s*);
  struct model_s* (*GetModelByIndex)(int);
  struct cl_entity_s* (*GetCurrentEntity)(void);
  struct player_info_s* (*PlayerInfo)(int);
  struct entity_state_s* (*GetPlayerState)(int);
  struct cl_entity_s* (*GetViewEntity)(void);
  void (*GetTimes)(int*, double*, double*);
  struct cvar_s* (*GetCvar)(const char*);
  void (*GetViewInfo)(float*, float*, float*, float*);
  struct model_s* (*GetChromeSprite)(void);
  void (*GetModelCounters)(int**, int**);
  void (*GetAliasScale)(float*, float*);
  float**** (*StudioGetBoneTransform)(void);
  float**** (*StudioGetLightTransform)(void);
  float*** (*StudioGetAliasTransform)(void);
  float*** (*StudioGetRotationMatrix)(void);
  void (*StudioSetupModel)(int, void**, void**);
  int (*StudioCheckBBox)(void);
  void (*StudioDynamicLight)(struct cl_entity_s*, struct alight_s*);
  void (*StudioEntityLight)(struct alight_s*);
  void (*StudioSetupLighting)(struct alight_s*);
  void (*StudioDrawPoints)(void);
  void (*StudioDrawHulls)(void);
  void (*StudioDrawAbsBBox)(void);
  void (*StudioDrawBones)(void);
  void (*StudioSetupSkin)(void*, int);
  void (*StudioSetRemapColors)(int, int);
  struct model_s* (*SetupPlayerModel)(int);
  void (*StudioClientEvents)(void);
  int (*GetForceFaceFlags)(void);
  void (*SetForceFaceFlags)(int);
  void (*StudioSetHeader)(void*);
  void (*SetRenderModel)(struct model_s*);
  void (*SetupRenderer)(int);
  void (*RestoreRenderer)(void);
  void (*SetChromeOrigin)(void);
  int (*IsHardware)(void);
  void (*GL_StudioDrawShadow)(void);
  void (*GL_SetRenderMode)(int);
  void (*StudioSetRenderamt)(int);
  void (*StudioSetCullState)(int);
  void (*StudioRenderShadow)(int, float*, float*, float*, float*);
} engine_studio_api_t;

typedef struct r_studio_interface_s {
  int version;
  int (*StudioDrawModel)(int);
  int (*StudioDrawPlayer)(int, struct entity_state_s*);
} r_studio_interface_t;
