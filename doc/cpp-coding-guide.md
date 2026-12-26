# C++ coding guide

This guide covers the C++ lines a change adds or edits. Existing code is not restyled to match it. In consensus-critical code the
[rule](../CONTRIBUTING.md#rules) that a change is never mixed with refactoring or formatting comes first.

Not covered are code moved unchanged and vendored code, for example `src/leveldb`, `src/secp256k1`, `src/univalue`, `src/crypto/ctaes`
and `src/scrypt-jane`. Code ported from Bitcoin Core keeps the form it has there, apart from what this code base needs; `.clang-format`
still applies to it.

[`.clang-format`](../.clang-format) sets the formatting and [`.clang-tidy`](../.clang-tidy) selects the clang-tidy checks.
[`CONTRIBUTING.md`](../CONTRIBUTING.md) has the language level and the rules on compiler warnings. For more detail, the sections link to
Bitcoin Core's documents, which may name macros and types that do not exist here.

## Names

| Name | Form |
|---|---|
| Variable, parameter, namespace | `item_count` |
| Data member | `m_item_count` |
| Global variable | `g_item_count` |
| Lock (`CCriticalSection`) | `cs_items` |
| Global or compile-time constant | `MAX_ITEMS` |
| Class, function, method | `ItemList`, `AddItem`; no `C` prefix for a class |
| Enumerator | `oak_wood` or `OakWood`, not `OAK_WOOD` |

- Test cases, RPC handlers and code added inside an existing class, function or enum follow the names around them.
- In ported code, Bitcoin Core's names win, inside existing code too.
- A name that an interface or framework fixes stays: an override, a serialisation method, a Qt slot connected by name.

More: [naming conventions][core-style].

## Casts and integer types

- Use a named or functional cast, not a C-style cast: `int(x)` between integer types; `static_cast` for other types and
  for a type name of two words, such as `unsigned int`; `reinterpret_cast` or `const_cast` where needed.
- Use `uint8_t` or `int8_t` for bytes. The sign of a bare `char` depends on the platform; use it only for text and for interfaces that
  take `char*`, such as the streams or a third-party API.

More: [casts][core-style], [`char`][core-data].

## Functions

- Prefer returning a result to filling an output parameter.
- Return `std::optional` when there may be no value.
- Order parameters: input, then in-out, then output.

```cpp
#include <map>
#include <optional>
#include <string>

std::optional<int> FindCount(const std::map<std::string, int>& counts, const std::string& label)
{
    const auto it = counts.find(label);
    if (it == counts.end()) return {};
    return it->second;
}
```

More: [functions and methods][core-functions].

## Assertions and input checks

- `assert` documents an assumption whose violation makes it unsafe to continue.
- Never use `assert` to validate user, network or other input. Check input and return an error; an RPC throws `JSONRPCError`.

More: [assertions and checks][core-assertions].

## Logging

- `LogPrint(BCLog::<category>, ...)` is the right macro most of the time. Use `LogPrintf` rarely: for start-up messages,
  infrequent and important events, and severe problems the operator must act on.
- `LogPrint` evaluates its arguments only when the category is enabled, so they must have no side effects.
- End the message with `\n`, except in `error()`, which adds it itself.
- Here and in `strprintf`, use no size specifiers (`%d`, not `%lld`), and pass a `std::string` without `.c_str()`.

More: [logging][core-logging], [strings and formatting][core-strings].

## Ownership

- Where possible, tie a resource to an object that releases it (RAII), so that an early return or an exception releases it too.
- Hold an allocation in a `std::unique_ptr` or a container, or in a `std::shared_ptr` where ownership is shared. A Qt object's
  parent owns it.

More: [general C++][core-general].

## Data structures

- Read from a map with `.find()`, as `FindCount` does. `[]` inserts a default element when the key is missing; writing with `[]` is fine.
- `&vec[0]` is not valid for an empty vector; use `vec.data()` and `vec.data() + vec.size()`. Do not rely on the bounds checks of a debug
  build.
- Initialise data members where they are declared: `int m_item_count{0};`. If there is a good reason not to, give it in a comment.
  A `std::vector`, `std::map` or `std::string` needs no initialiser.
- Declare constructors `explicit` by default, to avoid unintended conversions.
- Prefer `enum class` to `enum`: its enumerators do not convert to `int` implicitly and stay out of the surrounding scope.

More: [data structures][core-data].

## Locks

- `LOCK` holds the lock until the end of the enclosing block. When the rest of that block does not need it, give `LOCK` a block of its
  own.
- Take locks in the same order everywhere.
- Annotate with the macros of [`src/threadsafety.h`](../src/threadsafety.h). When a function whose caller must hold a lock is declared
  separately from its definition, `EXCLUSIVE_LOCKS_REQUIRED` goes on the declaration only, and the definition starts with
  `AssertLockHeld`.

```cpp
// drawer.h
#ifndef YACOIN_DRAWER_H
#define YACOIN_DRAWER_H

#include "sync.h"
#include "threadsafety.h"

#include <map>
#include <string>

class Drawer
{
public:
    void Add(const std::string& label, int count);

private:
    void AddLocked(const std::string& label, int count) EXCLUSIVE_LOCKS_REQUIRED(cs_items);

    CCriticalSection cs_items;
    std::map<std::string, int> m_items GUARDED_BY(cs_items);
};

#endif // YACOIN_DRAWER_H

// drawer.cpp
#include "drawer.h"

#include "sync.h"
#include "util.h"

#include <string>

void Drawer::AddLocked(const std::string& label, int count)
{
    AssertLockHeld(cs_items);
    m_items[label] = count;
}

void Drawer::Add(const std::string& label, int count)
{
    {
        LOCK(cs_items);
        AddLocked(label, count);
    }
    LogPrint(BCLog::DB, "Added %d items to %s\n", count, label);
}
```

More: [threads and synchronization][core-threads].

## Includes and namespaces

- Include every header whose names a file uses directly, even when another header includes it; a Boost header only within the
  limit the `lint` step of `ci/containers/check.sh` sets.
- Put code in the `.cpp` file, except for templates and functions that must be inlined for speed. One-line accessors in the class are
  fine.
- Do not add `using namespace`; write `std::string`.
- Close a namespace with a comment: `} // namespace shelf`.

More: [source code organization][core-source].

## Commits

- Make one change per commit. Each commit builds.
- Keep moves, renames and formatting apart from changes in behaviour. In consensus-critical code the rule at the top comes first.
- The message says what the commit changes and why, within the rules of [`CONTRIBUTING.md`](../CONTRIBUTING.md#rules).

More: [committing patches][core-commits].

[core-style]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#coding-style-c
[core-functions]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#coding-style-c-functions-and-methods
[core-assertions]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#assertions-and-checks
[core-logging]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#logging
[core-strings]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#strings-and-formatting
[core-general]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#general-c
[core-data]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#c-data-structures
[core-threads]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#threads-and-synchronization
[core-source]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/doc/developer-notes.md#source-code-organization
[core-commits]: https://github.com/bitcoin/bitcoin/blob/f53ba7ee780a5d49b8bdaf0339c8a8c40fd2f55b/CONTRIBUTING.md#committing-patches
