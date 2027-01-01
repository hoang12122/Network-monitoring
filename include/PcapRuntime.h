#pragma once

namespace netops {
// Windows: locates an installed Npcap (loaded on first use, never at start-up, so
// the program still runs without it). Other systems: always true.
bool pcapRuntimeReady();
} // namespace netops
