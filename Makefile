CXX ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra
TARGET ?= gb20x-unlock
SRC := src/main.cpp src/lib.cpp

all: $(TARGET)

$(TARGET): $(SRC) src/calib.h src/calib_gen.h
	$(CXX) $(CXXFLAGS) -o $@ $(SRC)

# Windows cross-build example:
#   make CXX=x86_64-w64-mingw32-g++ TARGET=gb20x-unlock.exe
clean:
	rm -f $(TARGET) gb20x-unlock.exe
.PHONY: all clean
