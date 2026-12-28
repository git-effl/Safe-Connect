#
# Safe-Connect Hardware SPKG Decrypt Helper Makefile
# Produces safeconnect_ushelper.skprx (temporary kernel helper loaded only during PUP extraction)
#

TARGET   = safeconnect_ushelper
OBJS     = src/main.o

LIBS     = -ltaihenForKernel_stub \
           -lSceSysclibForDriver_stub \
           -lSceThreadmgrForDriver_stub \
           -lSceSysmemForDriver_stub \
           -lSceCpuForDriver_stub \
           -lSceSblSmCommForKernel_stub \
           -lSceSblACMgrForDriver_stub

PREFIX   = arm-vita-eabi
CC       = $(PREFIX)-gcc
CFLAGS   = -Wall -O3 -Isrc -std=gnu99
LDFLAGS  = -Wl,-q -nostdlib -Wl,-z,max-page-size=0x10000 -Wl,-z,common-page-size=0x10000 -Wl,--defsym=__sce_headroom=0x10000

all: $(TARGET).skprx

$(TARGET).skprx: $(TARGET).velf
	vita-make-fself -c $< $@

$(TARGET).velf: $(TARGET).elf
	vita-elf-create -e exports.yml $< $@

$(TARGET).elf: $(OBJS)
	$(CC) $(LDFLAGS) $^ $(LIBS) -o $@

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(TARGET).skprx $(TARGET).velf $(TARGET).elf $(OBJS)

.PHONY: all clean
