ealert: ealert.c
	cc -g -o ealert ealert.c `pkg-config --cflags --libs gtk4`

clean:
	rm ealert *~
