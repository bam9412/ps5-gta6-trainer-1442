# GTA VI 14.42 trainer payload - modeled on the ps5-payload-sdk sample Makefile
ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF := gta6-trainer-1442.elf

CFLAGS := -Wall -Wextra -Werror -O2 -g -std=gnu11 -I src

all: $(ELF)

$(ELF): src/main.c src/trainer_logic.h
	$(CC) $(CFLAGS) -o $@ src/main.c -lpthread

clean:
	rm -f $(ELF)
