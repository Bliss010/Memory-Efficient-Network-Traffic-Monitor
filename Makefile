# Build without CMake:   make            (Linux / macOS)
#                        mingw32-make    (Windows, comes with WinLibs)
CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra
CPPFLAGS += -Icore -Iserver
LDLIBS   += -pthread
ifeq ($(OS),Windows_NT)
  EXE := .exe
  LDFLAGS += -static
  NETLIBS := -lws2_32
endif

CORE   := $(wildcard core/*.cpp)
SERVER := server/api.cpp server/http_server.cpp server/json.cpp server/monitor_service.cpp
HDRS   := $(wildcard core/*.h server/*.h)

all: monitor$(EXE) monitor-server$(EXE) run_tests$(EXE) run_server_tests$(EXE)

monitor$(EXE): cli/main.cpp $(CORE) $(HDRS)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $@ cli/main.cpp $(CORE) $(LDFLAGS) $(LDLIBS)

monitor-server$(EXE): server/main.cpp $(SERVER) $(CORE) $(HDRS)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $@ server/main.cpp $(SERVER) $(CORE) $(LDFLAGS) $(LDLIBS) $(NETLIBS)

run_tests$(EXE): tests/test_engine.cpp $(CORE) $(HDRS)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $@ tests/test_engine.cpp $(CORE) $(LDFLAGS) $(LDLIBS)

run_server_tests$(EXE): tests/test_server.cpp $(SERVER) $(CORE) $(HDRS)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $@ tests/test_server.cpp $(SERVER) $(CORE) $(LDFLAGS) $(LDLIBS) $(NETLIBS)

test: all
	./run_tests$(EXE)
	./run_server_tests$(EXE)
	python tests/run_tests.py

clean:
	$(RM) monitor$(EXE) monitor-server$(EXE) run_tests$(EXE) run_server_tests$(EXE)

.PHONY: all test clean
