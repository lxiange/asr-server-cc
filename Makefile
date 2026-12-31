FTLC ?= $(shell command -v ftlc 2>/dev/null || echo $(HOME)/.ftlc/bin/ftlc)
AR   ?= ar

CXXFLAGS ?= -std=gnu++23 -Wall -Wextra \
	-DMBEDTLS_USER_CONFIG_FILE=\"mbedtls_user_config.h\" \
	-Isrc \
	-isystem third_party/opus/include \
	-isystem third_party/mbedtls/include

OPUS_CFLAGS := -w -DOPUS_BUILD -DHAVE_LRINTF -DHAVE_LRINT -DVAR_ARRAYS -DFLOATING_POINT \
	-DPACKAGE_VERSION=\"1.5.2\" \
	-I../../third_party/opus/include \
	-I../../third_party/opus/celt \
	-I../../third_party/opus/silk \
	-I../../third_party/opus/silk/float \
	-I../../third_party/opus/src

MBEDTLS_CFLAGS := -w \
	-DMBEDTLS_USER_CONFIG_FILE=\"mbedtls_user_config.h\" \
	-I../../src \
	-I../../third_party/mbedtls/include \
	-I../../third_party/mbedtls/library

CORE_SRCS := \
	src/util.cpp \
	src/pb.cpp \
	src/json.cpp \
	src/crypto.cpp \
	src/net.cpp \
	src/opus.cpp \
	src/audio.cpp \
	src/wetype.cpp \
	src/qwen.cpp \
	src/doubao.cpp \
	src/ifly.cpp \
	src/baidu.cpp \
	src/sogou.cpp

SERVER_SRCS := $(CORE_SRCS) src/http_server.cpp src/realtime.cpp src/vk_server.cpp
CLI_SRCS    := $(CORE_SRCS) src/vk_test.cpp
TEST_SRCS   := $(CORE_SRCS) src/http_server.cpp src/realtime.cpp tests/unit_tests.cpp

BUILD_DIR := build
LIBS      := $(BUILD_DIR)/libopus.a $(BUILD_DIR)/libmbedtls.a
LDFLAGS   := -L$(BUILD_DIR) -lopus -lmbedtls

.PHONY: all clean test debug libs plugin install-plugin

all: $(BUILD_DIR)/vk-server $(BUILD_DIR)/vk-test

libs: $(LIBS)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/libopus.a: | $(BUILD_DIR)
	@mkdir -p $(BUILD_DIR)/opus_obj
	cd $(BUILD_DIR)/opus_obj && $(FTLC) -c $(OPUS_CFLAGS) \
		../../third_party/opus/src/*.c \
		../../third_party/opus/celt/*.c \
		../../third_party/opus/silk/*.c \
		../../third_party/opus/silk/float/*.c
	$(AR) rcs $@ $(BUILD_DIR)/opus_obj/*.o

$(BUILD_DIR)/libmbedtls.a: src/mbedtls_user_config.h | $(BUILD_DIR)
	@mkdir -p $(BUILD_DIR)/mbedtls_obj
	cd $(BUILD_DIR)/mbedtls_obj && $(FTLC) -c $(MBEDTLS_CFLAGS) \
		../../third_party/mbedtls/library/*.c
	$(AR) rcs $@ $(BUILD_DIR)/mbedtls_obj/*.o

$(BUILD_DIR)/vk-server: $(SERVER_SRCS) $(LIBS) | $(BUILD_DIR)
	$(FTLC) $(CXXFLAGS) -o $@ $(SERVER_SRCS) $(LDFLAGS)

$(BUILD_DIR)/vk-test: $(CLI_SRCS) $(LIBS) | $(BUILD_DIR)
	$(FTLC) $(CXXFLAGS) -o $@ $(CLI_SRCS) $(LDFLAGS)

$(BUILD_DIR)/unit_tests: $(TEST_SRCS) $(LIBS) | $(BUILD_DIR)
	$(FTLC) $(CXXFLAGS) -o $@ $(TEST_SRCS) $(LDFLAGS)

debug: CXXFLAGS := -std=gnu++23 -O0 -g -Wall -Wextra -DMBEDTLS_USER_CONFIG_FILE=\"mbedtls_user_config.h\" -Isrc -isystem third_party/opus/include -isystem third_party/mbedtls/include
debug: all

test: $(BUILD_DIR)/unit_tests
	./$(BUILD_DIR)/unit_tests

plugin:
	bash plugin/build.sh

install-plugin: plugin
	@mkdir -p "$(HOME)/Library/Application Support/TypeWhisper/Plugins"
	@rm -rf "$(HOME)/Library/Application Support/TypeWhisper/Plugins/VoiceKeyASRPlugin.bundle"
	cp -R "$(BUILD_DIR)/VoiceKeyASRPlugin.bundle" "$(HOME)/Library/Application Support/TypeWhisper/Plugins/"
	@echo "Installed to $(HOME)/Library/Application Support/TypeWhisper/Plugins/VoiceKeyASRPlugin.bundle"

clean:
	rm -rf $(BUILD_DIR)
