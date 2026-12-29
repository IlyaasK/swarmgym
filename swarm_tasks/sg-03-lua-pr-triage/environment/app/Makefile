.PHONY: all clean test

all:
	bash scripts/build.sh

test: all
	./build/public
	./build/canary

clean:
	rm -rf build
