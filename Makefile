CC = cc
CFLAGS = -g -O2 -Wall -Wextra $(shell pkg-config --cflags gtk4)
LDFLAGS = $(shell pkg-config --libs gtk4)

ealert: ealert.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

clean:
	rm -f ealert *~
