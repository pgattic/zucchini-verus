// Stands in for the header GN generates for //components/zucchini:buildflags.
//
// zucchini-sys-all (this repo) differs from the official zucchini-sys 0.1.1 in exactly this file:
// ALL four formats are enabled (PE, ELF, DEX, ZTF), like a Chromium developer (non-official)
// build. The official crate has DEX and ZTF off, as in Chrome's official Windows builds. This
// oracle is what the Rust port's DEX/ZTF support is checked against.

#ifndef COMPONENTS_ZUCCHINI_BUILDFLAGS_H_
#define COMPONENTS_ZUCCHINI_BUILDFLAGS_H_

#include "build/buildflag.h"

#define BUILDFLAG_INTERNAL_ENABLE_DEX() (1)
#define BUILDFLAG_INTERNAL_ENABLE_ELF() (1)
#define BUILDFLAG_INTERNAL_ENABLE_WIN() (1)
#define BUILDFLAG_INTERNAL_ENABLE_ZTF() (1)

#endif  // COMPONENTS_ZUCCHINI_BUILDFLAGS_H_
