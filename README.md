# Hashcat Rule Generator

## Basic Usage
**Usage:**
```
rulegenerator <configuration_file> <output_file>
<configuration_file>   The path to a configuration file in XML format (see documentation).
<output_file>          A .rule file for use with hashcat.
--help                 Show this help message.
--no-deduplication     Don't attempt to remove duplicates. This can speed things up when generating >1,000,000 rules.
```
**Description:**

Processes an XML configuration file and generates a corresponding hashcat .rule file for use when cracking passwords. The tool’s simple syntax enables easy generation of millions of rules, streamlining the password cracking process.

## XML File Format

The XML configuration file defines exactly how the program should produce the list of rules. Various commands are available to modify the raw password in different ways before checking it against the hash.

At its simplest, the file consists of command tags (`<c>`) inside a `<main>` node with a list of commands that are applied from top to bottom to the word. This includes changing capitalization, inserting and deleting letters, and much more. See the table for a complete list of commands.

Where things get really powerful is with the fork tags (`<f>`). When the program encounters one of these it creates one or more new branches. Branches are made off of each branch that already exists, so each fork tag creates exponentially more rules.

Inside of fork tags are branch tags (`<b>`). These contain command tags which tell the program how each branch is unique. As the program moves through the document, additional commands are applied to all the branches. 

If there would only be one command inside of a branch tag, you can instead directly place the command tag inside of the fork tag. 

The `maybe` keyword, when applied to command tags, acts like a mini-fork where one branch is simply nothing. If applied to fork tags, it’s like adding an empty option inside the fork. 

You can define your own custom charsets `?0`, `?1`, and so on with definition tags (`<d>`) in a `<defs>` tag at the top of your file. Format is `<d>?0=chars</d>` for Character, `<d>?1=word1|word2</d>` for String. Character classes and other definitions can be included, for example `<d>?2=?0?d</d>` would match `0123456789achrs`.

See the docs/examples folder for a few examples.

## Type Definitions

`Number`: An integer from 0 to 35. Ranges can be specified by `-` and multiple numbers can be specified with `,`.

`NumberNonZero`: Similar to Number, an integer from 1 to 35.

`NumberNegativeAllowed`: Similar to Number, an integer from -35 to 35.

`NumberOrNegative1`: Similar to Number, an integer from -1 to 35.

`Character`: One or more characters. Type the special character ? followed by l, u, d, s or a for character classes lowercase, uppercase, digits, symbols, and all respectively.

`String`: One or more strings. Separate words with |. 

`RawString`: A single string with no escaping. Spaces are included and do not separate arguments.


See Appendix A, allowed characters.

## Installing Hashcat

**Windows:**

Download hashcat binaries from [hashcat.net/hashcat](https://hashcat.net/hashcat/)

Extract and move to desired location

Open command prompt in that directory

Use `hashcat.exe` instead of `hashcat` for commands

**MacOS:**

brew install hashcat

**Linux:**

sudo apt install hashcat

## Tutorial

1. First, generate a few hashes:

`echo -n "password1234" | md5sum`

2. Put them all into a file.

3. Create a rule list using the program.

4. Find a word list. `rockyou.txt` is a relatively small list is widely used because it contains real passwords. Find it [here](https://github.com/josuamarcelc/common-password-list/raw/refs/heads/main/rockyou.txt/rockyou.txt.zip)

5. Crack the hashes. 

`hashcat your_hash_file.txt -m 0 -a 0 -O rockyou.txt -r your_rule_list.rule`

`-m 0`: Hash mode 0 (MD5)

`-a 0`: Attack mode 0 (Dictionary attack)

`-O`: Optimized kernel

## Complete list of commands

| Command | Syntax |
|--------|--------|
| Lowercase all letters | `low` |
| Uppercase all letters | `upp` |
| Toggle case of character at position (or all if no position given) | `tog [<position: Number>]` |
| Toggle character after the n'th instance of a separator | `tos <number: Number> <separator: Character>` |
| Title Case. Lowercase everything, then capitalize first letter and after separator (default space) | `tit [<separator: Character>]` |
| Duplicate a section of the word (default 1 time, max 9). If positive, `number_of_letters` counts from start, if negative, `number_of_letters` counts from end, and if 0, `number_of_letters` specifies the entire word. Appended to the end of the section that was duplicated. | `dup <number_of_letters: NumberNegativeAllowed> [number_of_times: NumberNonZero]` |
| Duplicate every character | `dua` |
| Reverse | `rev` |
| Mirror (Duplicate, reverse, and append) | `mir` |
| Move first character to end, default one time | `mfl [number_of_times: NumberNonZero]` |
| Move last character to start, default one time | `mlf [number_of_times: NumberNonZero]` |
| Insert string at position (-1 for last) | `ins <to_insert: String> <position: NumberOrNegative1>` |
| Insert character at position (-1 for last) | `inc <to_insert: Character> <position: NumberOrNegative1>` |
| Delete number of characters at position (-1 for end). If 0 specified for number, all from `<position>` onward deleted | `del <number: Number> <position: NumberOrNegative1>` |
| Delete all of a character class (`l`: lowercase, `u`: uppercase, `d`: digits, `s`: symbols) | `dec l\|u\|d\|s` |
| Replace all instances of `to_be_replaced` with `replacement` | `rep <to_be_replaced: Character> <replacement: Character>` |
| Purge all of that character | `pur <character: Character>` |
| Swap characters in the two positions. -1 and -2 swaps the last two positions (these are the only negative numbers allowed). | `swa <position_1: NumberNegativeAllowed> <position_2: NumberNegativeAllowed>` |
| Increment by 1 ASCII value | `asi <position: Number>` |
| Decrement by 1 ASCII value | `asd <position: Number>` |
| Replace with the character in front (N=N+1) | `ref <position: Number>` |
| Replace with the character behind (N=N-1) | `reb <position: Number>` |
| Custom command: append exactly the string given (careful!) | `cus <command: RawString>` |

## Allowed Characters
**Allowed Characters:**

```abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789«space»!”#$%&’()*+,-./:;<=>?@[\]^_`{|}~```

**The following must always be escaped to remain XML-safe:**

`<` escapes to `&lt;`

`>` escapes to `&gt;`

`&` escapes to `&amp;`

**The following must be escaped for type Character:**

`?` escapes to `??`

`«space»` escapes to `?«space»`

**The following must be escaped for type String:**

`?` escapes to `??`

`«space»` escapes to `?«space»`

`|` escapes to `?|`

## Built-in character classes

`?l`: `abcdefghijklmnopqrstuvwxyz`

`?u`: `ABCDEFGHIJKLMNOPQRSTUVWXYZ`

`?d`: `0123456789`

`?s`: ```«space»!”#$%&'()*+,-./:;<=>?@[\]^_`{|}~```

`?a`: `?l?u?d?s`

## Dev Environment Setup

Preferred development environment is vscode. Tested on mac.

1. Install xcode command line tools with `xcode-select --install`
2. Using homebrew install `llvm`, `ninja`, `cmake`
3. To override system clang, append `export PATH="/opt/homebrew/opt/llvm/bin:$PATH"` to ~/.zshrc
4. In vscode, install extensions "CMake Tools" and "C/C++"
5. Clone the git repo using "Clone Git Repository..." under the startup menu

### If Intellisense won't work...

Use `C/C++: Log Diagnostics`. The compiler path should be system clang, not homebrew clang. `CMake Tools` should NOT be referenced as a configuration provider.

If either of those is not the case, check to make sure `c_cpp_properties.json` or `settings.json` was not modified.

### Build

`CMake: Select Configure Preset` to switch between debug/release

Click `Build` in the bottom bar to build

### Installing

After building with `Release` configure preset:
```
sudo cmake --install /Users/levi/hashcat_rule_generator/build/release
```

### Uninstall

```
sudo xargs rm < build/release/install_manifest.txt
```