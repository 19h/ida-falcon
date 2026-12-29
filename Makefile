BUILD_DIR ?= build/default
CONFIG ?= Release
JOBS ?= 4
CMAKE ?= cmake
CTEST ?= ctest
CMAKE_ARGS ?=
FIRMWARE_ROOT ?= /media/null/ares/ad102/nvidia-firmware
FALCON_CORPUS ?= $(FIRMWARE_ROOT)/falcon_images
FALCON_REF ?= $(FIRMWARE_ROOT)/ref

configure = $(CMAKE) -S . -B "$(BUILD_DIR)" -DCMAKE_BUILD_TYPE="$(CONFIG)" \
    $(if $(IDA_SDK_DIR),-DIDA_SDK_DIR="$(IDA_SDK_DIR)") \
    $(if $(IDA_RUNTIME),-DIDA_RUNTIME="$(IDA_RUNTIME)") \
    $(if $(PREFIX),-DCMAKE_INSTALL_PREFIX="$(PREFIX)") \
    -DFALCON_CORPUS="$(FALCON_CORPUS)" -DFALCON_REF="$(FALCON_REF)" $(CMAKE_ARGS)
compile = $(CMAKE) --build "$(BUILD_DIR)" --config "$(CONFIG)" --parallel $(JOBS)
run_tests = $(CTEST) --test-dir "$(BUILD_DIR)" -C "$(CONFIG)" --output-on-failure --no-tests=error

.DEFAULT_GOAL := build
.PHONY: build install clean test test-corpus test-differential test-ida benchmark check inventory

build:
	$(configure)
	$(compile)

install: build
	$(CMAKE) --install "$(BUILD_DIR)" --config "$(CONFIG)"

clean:
ifneq ($(wildcard $(BUILD_DIR)/CMakeCache.txt),)
	$(CMAKE) --build "$(BUILD_DIR)" --config "$(CONFIG)" --target clean
endif

test: build
	$(run_tests) -L standalone

test-corpus: build
	$(run_tests) -L corpus

test-differential: build
	$(run_tests) -L differential

test-ida: build
	$(run_tests) -L integration

inventory:
	$(configure)
	$(compile) --target show_inventory

benchmark:
	$(configure) -DFALCON_BENCHMARK=ON
	$(compile) --target run_benchmark

check: build
	$(run_tests)
