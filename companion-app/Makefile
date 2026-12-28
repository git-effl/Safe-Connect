#
# Safe-Connect Companion App Makefile
# VitaSDK Toolchain Build Specification
#

TITLE_ID = SCNT00001
TARGET   = Safe-Connect-Companion
SOURCES  = src/main.c \
           src/debug_screen.c \
           src/storage.c \
           src/downloader.c \
           src/hw_crypto.c \
           src/pup_extractor.c \
           src/fs_extractor.c

OBJS     = $(SOURCES:.c=.o)
HELPER   = helper/safeconnect_ushelper.skprx

LIBS     = -lSceDisplay_stub \
           -lSceNet_stub \
           -lSceNetCtl_stub \
           -lSceCtrl_stub \
           -lScePower_stub \
           -lSceRtc_stub \
           -lSceSysmodule_stub \
           -lSceSysmem_stub \
           -ltaihen_stub

PREFIX   = arm-vita-eabi
CC       = $(PREFIX)-gcc
CFLAGS   = -Wall -O3 -Isrc -std=gnu11
LDFLAGS  = -Wl,-q -Wl,-z,max-page-size=0x10000 -Wl,-z,common-page-size=0x10000 -Wl,--defsym=__sce_headroom=0x10000

all: $(TARGET).vpk

$(HELPER):
	$(MAKE) -C helper

$(TARGET).vpk: eboot.bin param.sfo $(HELPER)
	vita-pack-vpk -s param.sfo -b eboot.bin \
		-a $(HELPER)=safeconnect_ushelper.skprx \
		-a sce_sys/icon0.png=sce_sys/icon0.png \
		-a sce_sys/livearea/contents/bg.png=sce_sys/livearea/contents/bg.png \
		-a sce_sys/livearea/contents/startup.png=sce_sys/livearea/contents/startup.png \
		-a sce_sys/livearea/contents/template.xml=sce_sys/livearea/contents/template.xml \
		$@

eboot.bin: $(TARGET).velf
	vita-make-fself -c $< $@

$(TARGET).velf: $(TARGET).elf
	vita-elf-create $< $@

$(TARGET).elf: $(OBJS)
	$(CC) $(LDFLAGS) $^ $(LIBS) -o $@

param.sfo:
	vita-mksfoex -s TITLE_ID=$(TITLE_ID) "Safe-Connect Companion" param.sfo

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	$(MAKE) -C helper clean
	rm -f $(TARGET).vpk $(TARGET).velf $(TARGET).elf $(OBJS) eboot.bin param.sfo

.PHONY: all clean $(HELPER)
