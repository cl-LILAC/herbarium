SBCL         ?= sbcl
SBCL_HEAP_MB ?= 256
BIN          := build/herbariumd

.PHONY: test build clean

test:
	$(SBCL) --noinform --non-interactive --load tests/run-tests.lisp

build:
	mkdir -p build
	$(SBCL) --dynamic-space-size $(SBCL_HEAP_MB) --noinform --non-interactive \
		--eval '(require :asdf)' \
		--eval '(require :sb-posix)' \
		--eval '(require :sb-bsd-sockets)' \
		--eval '(asdf:load-asd (merge-pathnames "herbarium.asd" (truename ".")))' \
		--eval '(asdf:load-system "herbarium")' \
		--eval '(sb-ext:save-lisp-and-die "$(BIN).tmp" :toplevel (function herbarium:herbariumd-cli-main) :executable t :save-runtime-options t :compression (if (member :sb-core-compression *features*) t nil))'
	mv -f "$(BIN).tmp" "$(BIN)"

clean:
	rm -rf build
