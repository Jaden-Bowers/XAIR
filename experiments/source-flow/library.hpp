#pragma once
#include "source.hpp"

namespace flow {
enum class LibraryEffect { missing, read, ordered };
LibraryEffect libraryEffect(const Source &s, Id call);
bool libraryScan(const Source &s, Id call);
bool libraryStateInput(const std::string &callee);
Id libraryDestination(const std::string &callee);
} // namespace flow
