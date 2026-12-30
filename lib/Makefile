# Bourne userspace zero-copy UDP transmit library.
# Output: build/lib/libbourne.a and build/lib/test_bourne

CXX      ?= g++
AR       ?= ar
CXX_STD  ?= $(shell $(CXX) -std=c++20 -x c++ -fsyntax-only /dev/null 2>/dev/null && echo -std=c++20 || echo -std=c++17)
CXXFLAGS ?= $(CXX_STD) -O2 -g -Wall -Wextra -fno-exceptions -fno-rtti -pthread
LDFLAGS  ?= -pthread

ROOT_DIR := $(abspath ..)
BUILD_DIR ?= $(ROOT_DIR)/build/lib
OBJ_DIR  := $(BUILD_DIR)/obj

LIB      := $(BUILD_DIR)/libbourne.a
TEST_BIN := $(BUILD_DIR)/test_bourne
HEADERS  := ../include/bourne.h ../include/uapi.h channel.h
LIB_OBJS := $(OBJ_DIR)/bourne.o
INCLUDES := -I../include -I.

.PHONY: all test clean

all: $(LIB) $(TEST_BIN)

$(OBJ_DIR):
	@mkdir -p $(OBJ_DIR)

$(OBJ_DIR)/%.o: %.cc $(HEADERS) | $(OBJ_DIR)
	$(CXX) $(CXXFLAGS) -fPIC $(INCLUDES) -c $< -o $@

$(LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

$(TEST_BIN): $(OBJ_DIR)/test_bourne.o $(LIB)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJ_DIR)/test_bourne.o $(LIB) $(LDFLAGS)

test: $(TEST_BIN)
	$(TEST_BIN)

clean:
	rm -rf $(BUILD_DIR)
