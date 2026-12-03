CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Wshadow -Wformat=2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong
LDLIBS  += -lssl -lcrypto -lpthread

COMMON  = src/net.o src/storage.o
SERVER  = src/server.o src/transfer.o src/http.o $(COMMON)
CLIENT  = src/client.o $(COMMON)

all: socketvault-server socketvault

socketvault-server: $(SERVER)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

socketvault: $(CLIENT)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

tests/unit: tests/unit.c src/storage.o
	$(CC) $(CFLAGS) -Isrc -o $@ $^ $(LDLIBS)

src/%.o: src/%.c src/*.h
	$(CC) $(CFLAGS) -c -o $@ $<

test: all tests/unit
	./tests/unit
	python3 tests/test_e2e.py

# Address and undefined-behaviour sanitizers
asan:
	$(MAKE) clean
	$(MAKE) test CFLAGS="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"

PREFIX ?= /usr/local

install: all
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 socketvault-server socketvault $(DESTDIR)$(PREFIX)/bin/

clean:
	rm -f src/*.o socketvault-server socketvault tests/unit

.PHONY: all test asan install clean
