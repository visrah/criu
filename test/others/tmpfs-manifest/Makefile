run:
	$(CC) -Wall -Wno-unused-result -Wno-sign-compare -Istub -idirafter ../../../criu/include -o test test.c && ./test

clean:
	rm -f test

.PHONY: run clean
