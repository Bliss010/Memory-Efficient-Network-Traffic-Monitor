# Build without CMake:   make            (Linux / macOS)
#                        mingw32-make    (Windows, comes with WinLibs)
CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra
CPPFLAGS += -Icore
LDLIBS   += -pthread
ifeq ($(OS),Windows_NT)
  EXE := .exe
  LDFLAGS += -static
endif

CORE := $(wildcard core/*.cpp)

all: monitor$(EXE) run_tests$(EXE)

monitor$(EXE): cli/main.cpp $(CORE) $(wildcard core/*.h)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $@ cli/main.cpp $(CORE) $(LDFLAGS) $(LDLIBS)

run_tests$(EXE): tests/test_engine.cpp $(CORE) $(wildcard core/*.h)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $@ tests/test_engine.cpp $(CORE) $(LDFLAGS) $(LDLIBS)

test: all
	./run_tests$(EXE)
	python tests/run_tests.py

clean:
	$(RM) monitor$(EXE) run_tests$(EXE)

.PHONY: all test clean
