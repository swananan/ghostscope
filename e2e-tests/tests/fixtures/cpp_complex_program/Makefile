CXX ?= g++
CXXFLAGS ?= -std=c++20 -g -O0 -Wall -Wextra
BINARY ?= cpp_complex_program
OBJ ?= main.o

all: $(BINARY)

$(BINARY): $(OBJ) split_views.o
	$(CXX) $(CXXFLAGS) -o $@ $^

$(OBJ): main.cpp standard.h
	$(CXX) $(CXXFLAGS) -DWITH_SPLIT_VIEWS -c -o $@ $<

# Keep the rest of the fixture at its existing source-line probe locations.
split_views.o: split_views.cpp
	$(CXX) $(CXXFLAGS) -O2 -c -o $@ $<

clean:
	rm -f cpp_complex_program main.o split_views.o

.PHONY: all clean
