cmake_minimum_required(VERSION 3.13)
project(cstrike_mod C)

add_compile_options(
  -m32
  -fvisibility=hidden
  -Wall
  -Wextra
  -Wno-unused-parameter
)

add_link_options(-m32)

add_library(cstrike_mod SHARED
  # keep-sorted start
  src/auth/crypto.c
  src/auth/ticket.c
  src/codepatch.c
  src/console.c
  src/cstrike/player_state.c
  src/cstrike/use_target.c
  src/features/auth.c
  src/features/autoflashlight.c
  src/features/autopistol.c
  src/features/autoreload.c
  src/features/autoshotgun.c
  src/features/autouse.c
  src/features/bhop.c
  src/features/bot.c
  src/features/buyammo.c
  src/features/chat.c
  src/features/crawl_measure.c
  src/features/crosshair.c
  src/features/cstatus.c
  src/features/cuserinfo.c
  src/features/freecam.c
  src/features/health_warning.c
  src/features/intermission.c
  src/features/mouse_wheel.c
  src/features/nvg.c
  src/features/passable_brush.c
  src/features/player_render.c
  src/features/scoreboard.c
  src/features/screen_fade.c
  src/features/smoke_field.c
  src/features/use_assist.c
  src/features/voice.c
  src/globals.c
  src/goldsrc/engine.c
  src/goldsrc/map_solids.c
  src/goldsrc/view_assist.c
  src/hooks/client.c
  src/hooks/clipboard.c
  src/hooks/filesystem.c
  src/hooks/input.c
  src/hooks/serverbrowser.c
  src/hooks/studio.c
  src/hooks/texture.c
  src/hooks/visibility.c
  src/main.c
  src/reload.c
  src/sandbox.c
  src/server.c
  # keep-sorted end
)
target_include_directories(cstrike_mod PRIVATE src)
target_link_libraries(cstrike_mod PRIVATE GL dl dobby m)
