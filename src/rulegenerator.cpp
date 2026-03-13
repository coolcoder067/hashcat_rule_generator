#include <pugixml.hpp>
#include <iostream>
#include <fstream>
#include <string>
#include <map>
#include <vector>
#include <variant>
#include <chrono>
#include <unordered_set>

// For terminal size
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/ioctl.h>
#include <stdio.h>
#include <unistd.h>
#endif


struct Command {
    std::vector<std::string> hashcatEquivalents;
    int stateTracker = 0;
    int numStates;
};
struct Fork;
using Branch = std::vector<std::variant<Command, Fork>>;
struct Fork {
    std::vector<Branch> branches;
    int stateTracker = 0; // May reach branches.length() if maybe==true, otherwise branches.length() - 1
    int numStates;
};
struct ParsedXML {
    std::map<char, std::string> defs;
    Branch sequence;
};
struct DescriptiveError : std::runtime_error {
    std::vector<std::string> context;
    DescriptiveError(const std::string& message) : std::runtime_error(message) {}
};

using HashcatArguments = std::vector<std::vector<std::string>>;

void displayHelp(std::string errorMessage = "") { 
    if (!errorMessage.empty()) {
        std::cerr << "[Error] " << errorMessage << "\n\n";
    }
    std::cout
        << "Usage:\n"
        << "rulegenerator <configuration_file> <output_file>\n"
        << "<configuration_file>   The path to a configuration file in XML format (see documentation).\n"
        << "<output_file>          A .rule file for use with hashcat.\n"
        << "--help                 Show this help message.\n\n"
        << "Description:\n"
        << "Processes an XML configuration file and generates a corresponding hashcat .rule file for use when cracking passwords. The tool’s simple syntax enables easy generation of millions of rules, streamlining the password cracking process.\n";
    std::exit(static_cast<int>(!errorMessage.empty()));
}

std::map<std::string, std::string> getAttributes(pugi::xml_node node, std::vector<std::string> attributesAllowed) {
    std::map<std::string, std::string> map;
    for (pugi::xml_attribute attr : node.attributes()) {
        bool allowed = false;
        for (std::string attrAllowed : attributesAllowed) {
            if (std::string(attr.name()) == attrAllowed) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            throw DescriptiveError("Attribute \"" + std::string(attr.name()) + "\" not allowed.");
        }
        map[std::string(attr.name())] = attr.value();
    }
    return map;
}

std::string number_to_hashcat_string(int num, std::string type) {
    try {
        if (type == "Number") {
            if (num < 0 || num > 35) {
                throw DescriptiveError("Invalid range for type Number.");
            }
        } else if (type == "NumberNegativeAllowed") {
            if (num < -35 || num > 35) {
                throw DescriptiveError("Invalid range for type NumberNegativeAllowed.");
            }
        } else if (type == "NumberOrNegative1") {
            if (num < -1 || num > 35) {
                throw DescriptiveError("Invalid range for type NumberOrNegative1.");
            }
        } else if (type == "NumberNonZero") {
            if (num < 1 || num > 35) {
                throw DescriptiveError("Invalid range for type NumberNonZero.");
            }
        }
        if (num >= 10) {
            return std::string(1, static_cast<char>(num - 10 + 65));
        }
        if (num <= -10) {
            return "-" + std::string(1, static_cast<char>(-num - 10 + 65));
        }
        return std::to_string(num);
    }
    catch (DescriptiveError& error) {
        error.context.push_back("while processing number `" + std::to_string(num) + "`");
        throw;
    }
}

const std::map<char, std::string> CHARACTER_CLASSES = {
    {'l', "abcdefghijklmnopqrstuvwxyz"},
    {'u', "ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
    {'d', "0123456789"},
    {'h', "0123456789abcdef"},
    {'H', "0123456789ABCDEF"},
    {'s', " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"},
    {'a', "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"}
};

HashcatArguments processArgs(std::string args, std::vector<std::string> types, std::map<char, std::string> defs, int not_required_starting_with = -1) {
    // Length of return: types.length()
    // Some vectors may be empty if not required
    // TODO escape question marks
    // Types: Number, Character, NumberNegativeAllowed, String, NumberOrNegative1
    // RawString not processed here
    HashcatArguments processed;
    int i = 0;
    for (std::string type : types) {
        std::vector<std::string> possibilities;
        if (type == "Number" || type == "NumberNegativeAllowed" || type == "NumberOrNegative1" || type == "NumberNonZero") { 
            // Multiple numbers with - and ,
            int minus_sign_buffer;
            bool minus_sign_buffer_defined = false;
            int start_after_symbol = i;
            try {
                while (true) {
                    if (i >= args.length() || args[i] == ' ') {
                        if (i == start_after_symbol) {
                            // Nothing there
                            break;
                        }
                        int number_latest = std::stoi(args.substr(start_after_symbol, i - start_after_symbol));
                        if (minus_sign_buffer_defined) {
                            if (minus_sign_buffer >= number_latest) {
                                throw DescriptiveError("Invalid number range.");
                            }
                            for (int j = minus_sign_buffer; j <= number_latest; j++) {
                                possibilities.push_back(number_to_hashcat_string(j, type));
                            }
                            minus_sign_buffer_defined = false;
                        } else {
                            possibilities.push_back(number_to_hashcat_string(number_latest, type));
                        }
                        break;
                    } else if (args[i] == ',') {
                        if (i == start_after_symbol) {
                            // This means there was no number after the symbol. Two symbols in a row are not allowed.
                            throw DescriptiveError("Invalid number.");
                        }
                        int number_latest = std::stoi(args.substr(start_after_symbol, i - start_after_symbol));
                        if (minus_sign_buffer_defined) {
                            if (minus_sign_buffer >= number_latest) {
                                throw DescriptiveError("Invalid number range.");
                            }
                            for (int j = minus_sign_buffer; j <= number_latest; j++) {
                                possibilities.push_back(number_to_hashcat_string(j, type));
                            }
                            minus_sign_buffer_defined = false;
                        } else {
                            possibilities.push_back(number_to_hashcat_string(number_latest, type));
                        }
                        start_after_symbol = i + 1;
                    } else if (args[i] == '-') {
                        if (i != start_after_symbol) {
                            if (minus_sign_buffer_defined) {
                                // This means there was no number after the symbol.
                                throw DescriptiveError("Invalid number.");
                            }
                            minus_sign_buffer = std::stoi(args.substr(start_after_symbol, i - start_after_symbol));
                            minus_sign_buffer_defined = true;
                            start_after_symbol = i + 1;
                        }
                    } else if (args[i] >= '0' && args[i] <= '9') {
                        // Do nothing
                    } else {
                        throw DescriptiveError("Invalid character found in number.");
                    }
                    i++;
                    if (i > 1000) {
                        throw DescriptiveError("Argument is too long. Check that definitions aren't referencing one another.");
                    }
                }
            }
            catch (const std::invalid_argument&) { // This means the std::stoi failed.
                throw DescriptiveError("Invalid number.");
            }
            catch (const std::out_of_range&) {
                throw DescriptiveError("Invalid number.");
            }
        } else if (type == "Character") {
            // Multiple characters supported. ? for character class and definitions. Escaped ? and <space>.
            while (i < args.length()) {
                if (args[i] == '?') {
                    if (i + 1 < args.length()) {
                        i++;
                    } else {
                        throw DescriptiveError("Escape character `?` found at end of argument.");
                    }
                    if (args[i] == '?' || args[i] == ' ') {
                        possibilities.push_back(std::string(1, args[i]));
                    } else if (CHARACTER_CLASSES.contains(args[i])) {
                        for (char c_class_char : CHARACTER_CLASSES.at(args[i])) {
                            possibilities.push_back(std::string(1, c_class_char));
                        }
                    } else if (args[i] >= '0' && args[i] <= '9') {
                        if (defs.contains(args[i])) {
                            args.insert(i + 1, defs.at(args[i]));
                        } else {
                            throw DescriptiveError("Definition `?" + std::string(1, args[i]) + "` was not defined.");
                        }
                    } else {
                        throw DescriptiveError("Attemped to escape the character `" + std::string(1, args[i]) + "`. You can't escape that character.");
                    }
                } else if (args[i] == ' ') {
                    break;
                } else {
                    possibilities.push_back(std::string(1, args[i]));
                }
                i++;
                if (i > 1000) {
                    throw DescriptiveError("Argument is too long. Check that definitions aren't referencing one another.");
                }
            }
        } else if (type == "String") {
            // Multiple strings with |, definitions, ?, <space> and | escaped
            int start_after_symbol = i;
            std::string buffer = "";
            while (true) {
                if (i >= args.length() || args[i] == '|' || args[i] == ' ') {
                    if (buffer.length() == 0) {
                        throw DescriptiveError("Invalid string.");
                    }
                    possibilities.push_back(buffer);
                    buffer = "";
                    if (i >= args.length() || args[i] == ' ') {
                        break;
                    }
                } else if (args[i] == '?') {
                    if (i + 1< args.length()) {
                        i++;
                    } else {
                        throw DescriptiveError("Escape character `?` found at end of argument.");
                    }
                    if (args[i] == '?' || args[i] == '|' || args[i] == ' ') {
                        buffer += args[i];
                    } else if (args[i] >= '0' && args[i] <= '9') {
                        if (defs.contains(args[i])) {
                            args.insert(i + 1, defs.at(args[i]));
                        } else {
                            throw DescriptiveError("Definition `?" + std::string(1, args[i]) + "` was not defined.");
                        }
                    } else {
                        throw DescriptiveError("Attemped to escape the character `" + std::string(1, args[i]) + "`. You can't escape that character.");
                    }
                } else {
                    buffer += args[i];
                }
                i++;
                if (i > 1000) {
                    throw DescriptiveError("Argument is too long. Check that definitions aren't referencing one another.");
                }
            }
        } else {
            // Just in case—shouldn't happen
            throw DescriptiveError("Internal error: something went horribly wrong.");
        }
        processed.push_back(possibilities);
        while (i < args.length() && args[i] == ' ') {
            i++;
        }
    }
    if (i < args.length()) {
        throw DescriptiveError("Excess arguments were given.");
    }
    // Processed will always have the same number of items as types.size()
    if (!types.empty()) {
        if (not_required_starting_with > 0) {
            if (processed[not_required_starting_with - 1].empty()) {
                throw DescriptiveError("Insufficient arguments were given.");
            }
        } else {
            if (processed[processed.size() - 1].empty()) {
                throw DescriptiveError("Insufficient arguments were given.");
            }
        }
    }
    return processed;
}

std::string repeatString(const std::string& str, std::string times) {
    std::string result;
    for (int i = 0; i < std::stoi(times); ++i) {
        result += str;
    }
    return result;
}

std::vector<std::string> hashcatEquivalents(std::string name, std::string args, std::map<char, std::string> defs) {
    std::vector<std::string> hashcatRules;
    if (name == "low") { // Lowercase
        HashcatArguments processedArgs = processArgs(args, {}, defs); // Make sure there are no args
        hashcatRules.push_back("l");
    } else if (name == "upp") { // Uppercase
        HashcatArguments processedArgs = processArgs(args, {}, defs); // Make sure there are no args
        hashcatRules.push_back("u");
    } else if (name == "tog") { // Toggle
        HashcatArguments processedArgs = processArgs(args, {"Number"}, defs, 0); // One argument, type number, not required
        if (processedArgs[0].size() > 0) {
            for (std::string position : processedArgs[0]) {
                hashcatRules.push_back("T" + position);
            }
        } else {
            hashcatRules.push_back("t");
        }
    } else if (name == "tos") { // Toggle separator
        HashcatArguments processedArgs = processArgs(args, {"Number", "Character"}, defs);
        for (std::string number : processedArgs[0]) {
            for (std::string separator : processedArgs[1]) {
                hashcatRules.push_back("3" + number + separator);
            }
        }
    } else if (name == "tit") { // Title case
        HashcatArguments processedArgs = processArgs(args, {"Character"}, defs, 0);
        if (processedArgs[0].empty()) {
            hashcatRules.push_back("E");
        } else {
            for (std::string separator : processedArgs[0]) {
                hashcatRules.push_back("e" + separator);
            }
        }
    } else if (name == "dup") { // Duplicate
        HashcatArguments processedArgs = processArgs(args, {"NumberNegativeAllowed", "NumberNonZero"}, defs, 1);
        if (processedArgs[1].empty()) {
            processedArgs[1].push_back("1");
        }
        /*
        <number_of_letters> = 0, <number_of_times> = 1 ---> d
        <number_of_letters> = 0, <number_of_times> > 1 ---> pN
        <number_of_letters> = 1      ---> z<number_of_times>
        <number_of_letters> =-1      ---> Z<number_of_times>
        <number_of_letters> > 1      ---> y<number_of_letters> repeating
        <number_of_letters> <-1      ---> Y<number_of_letters> repeating
        */
        for (std::string number_of_letters : processedArgs[0]) {
            for (std::string number_of_times : processedArgs[1]) {
                if (number_of_letters == "0") {
                    if (number_of_times == "1") {
                        hashcatRules.push_back("d");
                    } else {
                        hashcatRules.push_back("p" + number_of_times);
                    }
                } else if (number_of_letters == "1") {
                    hashcatRules.push_back("z" + number_of_times);
                } else if (number_of_letters == "-1") {
                    hashcatRules.push_back("Z" + number_of_times);
                } else if (number_of_letters.starts_with("-")) {
                    hashcatRules.push_back(repeatString("y" + number_of_letters.substr(1), number_of_times));
                } else {
                    hashcatRules.push_back(repeatString("Y" + number_of_letters, number_of_times));
                }
            }
        }
    } else if (name == "dua") { // Duplicate all
        HashcatArguments processedArgs = processArgs(args, {}, defs); // Make sure there are no args
        hashcatRules.push_back("q");
    } else if (name == "rev") { // Reverse
        HashcatArguments processedArgs = processArgs(args, {}, defs); // Make sure there are no args
        hashcatRules.push_back("r");
    } else if (name == "mir") { // Mirror
        HashcatArguments processedArgs = processArgs(args, {}, defs); // Make sure there are no args
        hashcatRules.push_back("f");
    } else if (name == "mfl") { // Move First to Last
        HashcatArguments processedArgs = processArgs(args, {"NumberNonZero"}, defs, 0);
        if (processedArgs[0].empty()) {
            processedArgs[0].push_back("1");
        }
        for (std::string number_of_times : processedArgs[0]) {
            hashcatRules.push_back(repeatString("{", number_of_times));
        }
    } else if (name == "mlf") { // Move Last to First
        HashcatArguments processedArgs = processArgs(args, {"NumberNonZero"}, defs, 0);
        if (processedArgs[0].empty()) {
            processedArgs[0].push_back("1");
        }
        for (std::string number_of_times : processedArgs[0]) {
            hashcatRules.push_back(repeatString("}", number_of_times));
        }
    } else if (name == "ins" || name == "inc") { // Insert String / Character
        // This is our first type String. This means we must iterate over every letter
        HashcatArguments processedArgs = processArgs(args, {(name == "ins" ? "String" : "Character"), "NumberOrNegative1"}, defs);
        for (std::string position : processedArgs[1]) {
            for (std::string to_insert : processedArgs[0]) {
                std::string hc_rule = "";
                if (position == "0") {
                    // Reverse
                    for (int i = to_insert.length() - 1; i >= 0; i--) {
                        hc_rule += "^";
                        hc_rule += to_insert[i];
                    }
                } else if (position == "-1") {
                    // Normal
                    for (int i = 0; i < to_insert.length(); i++) {
                        hc_rule += "$";
                        hc_rule += to_insert[i];
                    }
                } else {
                    // Reverse
                    for (int i = to_insert.length() - 1; i >= 0; i--) {
                        hc_rule += "i";
                        hc_rule += position;
                        hc_rule += to_insert[i];
                    }
                }
                hashcatRules.push_back(hc_rule);
            }
        }
    } else if (name == "del") { // Delete
        HashcatArguments processedArgs = processArgs(args, {"Number", "NumberOrNegative1"}, defs);
        for (std::string number : processedArgs[0]) {
            for (std::string position : processedArgs[1]) {
                if (number == "0") { // All from position onward deleted
                    if (position.starts_with('-')) {
                        throw DescriptiveError("Invalid arguments for command `del`. If 0 specified for Number, -1 may not be specified for position.");
                    }
                    hashcatRules.push_back("'" + position);
                } else if (position == "0") { // Delete at beginning
                    hashcatRules.push_back(repeatString("[", number));
                } else if (position == "-1") { // Delete at end
                    hashcatRules.push_back(repeatString("]", number));
                } else if (number == "1") { // Delete in middle
                    hashcatRules.push_back("D" + position);
                } else { // Delete range
                    hashcatRules.push_back("O" + position + number);
                }
            }
        }
    } else if (name == "dec") { // Delete class
        HashcatArguments processedArgs = processArgs(args, {"Character"}, defs);
        for (std::string cc : processedArgs[0]) {
            if (!(cc == "l" || cc == "u" || cc == "d" || cc == "s" || cc == "h" || cc == "H")) {
                throw DescriptiveError("Invalid command. `dec` was found with an unrecognized character class. Possible values are l, u, d, s."); // Technically, h and H, but those are rarely used and not worth mentioning.
            }
            hashcatRules.push_back("~@?" + cc);
        }
    } else if (name == "rep") { // Replace
        HashcatArguments processedArgs = processArgs(args, {"Character", "Character"}, defs);
        for (std::string to_be_replaced : processedArgs[0]) {
            for (std::string replacement : processedArgs[1]) {
                hashcatRules.push_back("s" + to_be_replaced + replacement);
            }
        }
    } else if (name == "pur") { // Purge
        HashcatArguments processedArgs = processArgs(args, {"Character"}, defs);
        for (std::string character : processedArgs[0]) {
            hashcatRules.push_back("@" + character);
        }
    } else if (name == "swa") { // Swap
        HashcatArguments processedArgs = processArgs(args, {"NumberNegativeAllowed", "NumberNegativeAllowed"}, defs); 
        for (std::string position1 : processedArgs[0]) {
            for (std::string position2 : processedArgs[1]) {
                if (position1.starts_with("-") || position2.starts_with("-")) {
                    if ((position1 == "-1" && position2 == "-2") ||(position1 == "-2" && position2 == "-1")) {
                        hashcatRules.push_back("K");
                    } else {
                        throw DescriptiveError("Invalid arguments for command `swa`. If position -1 is specified, position -2 must also be specified, and vice versa.");
                    }
                } else if (position1 == position2) {
                    throw DescriptiveError("Arguments for command `swa` may not be the same.");
                } else if ((position1 == "0" && position2 == "1") ||(position1 == "1" && position2 == "0")) {
                    hashcatRules.push_back("k");
                } else {
                    hashcatRules.push_back("*" + position1 + position2);
                }
            }
        }
    } else if (name == "asi") { // Ascii increment
        HashcatArguments processedArgs = processArgs(args, {"Number"}, defs); 
        for (std::string position : processedArgs[0]) {
            hashcatRules.push_back("+" + position);
        }
    } else if (name == "asd") { // Ascii Decrement
        HashcatArguments processedArgs = processArgs(args, {"Number"}, defs); 
        for (std::string position : processedArgs[0]) {
            hashcatRules.push_back("-" + position);
        }
    } else if (name == "ref") { // Replace front
        HashcatArguments processedArgs = processArgs(args, {"Number"}, defs); 
        for (std::string position : processedArgs[0]) {
            hashcatRules.push_back("." + position);
        }
    } else if (name == "reb") { // Replace back
        HashcatArguments processedArgs = processArgs(args, {"Number"}, defs); 
        for (std::string position : processedArgs[0]) {
            hashcatRules.push_back("," + position);
        }
    } else if (name == "cus") {
        hashcatRules.push_back(args);
    }
    return hashcatRules;
}

Command processCommand(pugi::xml_node command_node, std::map<char, std::string> defs) {
    std::string contents = command_node.child_value();
    try {
        Command command;
        bool command_maybe = false;
        std::map<std::string, std::string> attrs = getAttributes(command_node, {"maybe"});
        if (attrs.contains("maybe")) {
            if (attrs["maybe"] == "true") {
                command_maybe = true;
            } else if (attrs["maybe"] != "false") {
                throw DescriptiveError("Unrecognized value for \"maybe\" attribute.");
            }
        }
        int i = 0; // Pointer for contents
        while (i < contents.length() && contents[i] == ' ') i++; // Ignore spaces
        int starting_index = i;
        while (i < contents.length() && contents[i] != ' ') i++; // Read all characters
        if (i == starting_index) {
            throw DescriptiveError("Empty command node not valid.");
        }
        std::string command_name = contents.substr(starting_index, i - starting_index);
        while (i < contents.length() && contents[i] == ' ') i++; // Ignore spaces
        command.hashcatEquivalents = hashcatEquivalents(command_name, contents.substr(i), defs); // Important part
        command.numStates = command.hashcatEquivalents.size() + command_maybe;
        return command;
    }
    catch (DescriptiveError& error) {
        error.context.push_back("while processing command node with contents `" + contents + "`");
        throw;
    }
}

Fork processFork(pugi::xml_node fork_node, std::map<char, std::string> defs) {
    Fork fork;
    std::map<std::string, std::string> attrs = getAttributes(fork_node, {"maybe"});
    bool fork_maybe = false;
    if (attrs.contains("maybe")) {
        if (attrs["maybe"] == "true") {
            fork_maybe = true;
        } else if (attrs["maybe"] != "false") {
            throw DescriptiveError("Unrecognized value for \"maybe\" attribute. Possible values are \"true\" or \"false\".");
        }
    }
    if (!fork_node.first_child()) {
        throw DescriptiveError("Empty fork node not valid.");
    }
    int branch_index = 0;
    for (pugi::xml_node branch_node : fork_node.children()) {
        try {
            getAttributes(branch_node, {}); // Make sure there aren't attributes
            std::string branch_node_name = branch_node.name();
            if (branch_node_name == "b") {
                if (!branch_node.first_child()) {
                    throw DescriptiveError("Empty branch node not valid.");
                }
                Branch branch;
                for (pugi::xml_node command_node : branch_node.children()) {
                    std::string command_node_name = command_node.name();
                    if (command_node_name == "c") {
                        branch.push_back(processCommand(command_node, defs));
                    } else if (command_node_name == "f") {
                        branch.push_back(processFork(command_node, defs));
                    } else if (command_node_name == "b") {
                        throw DescriptiveError("Branches can only go inside of forks.");
                    } else if (command_node_name == "d") {
                        throw DescriptiveError("Definitions must be declared inside a <defs> tag at the main level.");
                    } else {
                        throw DescriptiveError("Unrecognized node name \"" + command_node_name + "\"");
                    }
                }
                fork.branches.push_back(branch);
            } else if (branch_node_name == "c") {
                Branch branch;
                branch.push_back(processCommand(branch_node, defs));
                fork.branches.push_back(branch);
            } else if (branch_node_name == "d") {
                throw DescriptiveError("Definitions must be declared inside a <defs> tag at the main level.");
            } else if (branch_node_name == "f") {
                throw DescriptiveError("Forks may not be directly inside another fork.");
            } else {
                throw DescriptiveError("Unrecognized node name \"" + branch_node_name + "\"");
            }
        }
        catch (DescriptiveError& error) {
            error.context.push_back("while processing branch " + std::to_string(branch_index) + " of fork");
            throw;
        }
        branch_index++;
    }
    fork.numStates = fork_maybe + fork.branches.size();
    return fork;
}

void processDefinition(pugi::xml_node def_node, ParsedXML &conf) {
    std::string contents = def_node.child_value();
    try {
        getAttributes(def_node, {}); // make sure no attributes are there
        if (contents.length() < 3 || contents[0] != '?' || !isdigit(contents[1])) {
            throw DescriptiveError("Invalid definition. Example definition: <d>?0=1234</d> would match the numbers 1, 2, 3, 4.");
        }
        char number = contents[1];
        if (conf.defs.contains(number)) {
            throw DescriptiveError("A definition for ?" + std::to_string(number) + " already exists.");
        }
        int i = 2; // Pointer for contents
        while (i < contents.length() && contents[i] == ' ') {
            i++;
        }
        if (contents[i++] != '=') {
            throw DescriptiveError("Invalid definition. Example definition: <d>?0=1234</d> would match the numbers 1, 2, 3, 4.");
        }
        while (i < contents.length() && contents[i] == ' ') {
            i++;
        }
        if (i >= contents.length()) {
            throw DescriptiveError("Invalid definition. Example definition: <d>?0=1234</d> would match the numbers 1, 2, 3, 4.");
        }
        conf.defs[number] = contents.substr(i);
    }
    catch (DescriptiveError& error) {
        error.context.push_back("while processing definition node of contents `" + contents + "`");
        throw;
    }
}

const int RULES_LIMIT = 5e8; // 500,000,000
int estimateAmount(Branch& branch) {
    int count = 1;
    struct MyVisitor {
        int& count;
        void operator()(Command& command) const {
            count *= command.numStates;
            if (count > RULES_LIMIT) {
                throw DescriptiveError("Exceeded limit of " + std::to_string(RULES_LIMIT) + " rules!");
            }
        }
        void operator()(Fork& fork) const {
            int branchCount = 0;
            for (int i = 0; i < fork.numStates; i++) {
                if (i < fork.branches.size()) {
                    branchCount += estimateAmount(fork.branches[i]);
                } else {
                    branchCount += 1;
                }
            }
            count *= branchCount;
            if (count > RULES_LIMIT) {
                throw DescriptiveError("Exceeded limit of " + std::to_string(RULES_LIMIT) + " rules!");
            }
        }
    };
    MyVisitor myVisitor{count}; // Create Visitor
    for (std::variant<Command, Fork> node : branch) {
        std::visit(myVisitor, node); // Visit each node in the branch passed
    }
    return count;
}

bool incrementState(Branch& branch) { // "Mixed-radix counter" covers all possible states, returns true if successful
    struct VisitorIncrement {
        bool& done;
        void operator()(Command& command) {
            if (command.stateTracker + 1 >= command.numStates) {
                command.stateTracker = 0;
                done = false;
            } else {
                command.stateTracker += 1;
                done = true;
            }
        }
        void operator()(Fork& fork) {
            if (fork.stateTracker < fork.branches.size()) {
                done = incrementState(fork.branches[fork.stateTracker]); // Attempt to recursively increment, but not if it's in `maybe` state
            }
            if (!done) {
                fork.stateTracker++;
                if (fork.stateTracker < fork.numStates) {
                    done = true;
                } else {
                    fork.stateTracker = 0;
                    done = false;
                }
            }
        }
    };

    bool done = false;
    for (int i = branch.size() - 1; i >=0; i--) {
        std::visit(VisitorIncrement{done}, branch[i]);
        if (done) {
            break;
        }
    }
    return done;
}

std::string getOutput(Branch& branch) {
    struct VisitorGetHashcatCommands {
        std::string& rule;
        void operator()(Fork& fork) {
            if (fork.stateTracker < fork.branches.size()) {
                rule += getOutput(fork.branches[fork.stateTracker]);
            }
        }
        void operator()(Command& command) {
            if (command.stateTracker < command.hashcatEquivalents.size()) {
                rule += command.hashcatEquivalents[command.stateTracker];
            }
        }
    };
    std::string rule;
    for (std::variant<Command, Fork> command_or_fork : branch) {
        std::visit(VisitorGetHashcatCommands{rule}, command_or_fork);
    }
    return rule;
}

int terminalWidth() {
    #ifdef _WIN32
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &csbi);
        return csbi.srWindow.Right - csbi.srWindow.Left + 1;
    #else
        struct winsize w;
        ioctl(STDOUT_FILENO, TIOCGWINSZ, &w);
        return w.ws_col;
    #endif
}

void progressBar(float progress) {
    const int barWidth = terminalWidth() - 8; // 2 for surrounding brackets, 3 for number, 1 for percent symbol, 2 for spaces
    std::cout << "\r\033[1;36m[";
    for (int i = 0; i < barWidth; i++) {
        if (i < barWidth * progress) {
            std::cout << "█";
        } else {
            std::cout << "░";
        }
    }
    std::cout << "] " << std::setw(3) << int(progress * 100.0) << "%\033[0m ";
    std::cout.flush();
}

int main(int argc, char* argv[]) {
    try {
        // Process arguments and open files
        bool no_deduplication = false;
        std::vector<std::string> args;
        for (int i = 1; i < argc; i++) {
            args.push_back(argv[i]);
        }
        for (int i = args.size() - 1; i >= 0; i--) {
            if (args[i] == "--help") {
                displayHelp();
            } else if (args[i] == "--no-deduplication") {
                no_deduplication = true;
                args.erase(args.begin() + i);
            } else if (args[i].starts_with("--")) {
                displayHelp("Unknown option " + args[i]);
            }
        }
        if (args.size() != 2) {
            displayHelp("Expected exactly two arguments.");
        }
        pugi::xml_document doc;
        pugi::xml_parse_result parse_result = doc.load_file(args[0].c_str());
        if (!parse_result) {
            throw DescriptiveError("Could not open input file \"" + args[0] + "\". Description: \"" + parse_result.description() + "\" Error Offset: " + std::to_string(parse_result.offset));
        }
        std::ofstream outputFile(args[1], std::ios::out | std::ios::trunc);
        if (!outputFile) {
            throw DescriptiveError("Could not open output file \"" + args[1] + "\".");
        }
        // XML File Parsing
        // This is done before rule generation to not waste time making millions of rules only for there to be an error in the XML.
        ParsedXML conf;
        bool seen_main = false;
        bool seen_defs = false;
        for (pugi::xml_node root_node : doc.children()) {
            std::string root_node_name = root_node.name();
            if (root_node_name == "main") {
                if (seen_main) {
                    throw DescriptiveError("Multiple <main> nodes found.");
                }
                seen_main = true;
                // Process main node
                for (pugi::xml_node node : root_node.children()) {
                    std::string node_name = node.name();
                    if (node_name == "d") {
                        throw DescriptiveError("Definitions must be declared inside a <defs> tag at the main level.");
                    } else if (node_name == "c") { // Parse command
                        conf.sequence.push_back(processCommand(node, conf.defs));
                    } else if (node_name == "f") {
                        conf.sequence.push_back(processFork(node, conf.defs));
                    } else if (node_name == "b") {
                        throw DescriptiveError("Branches can only go inside forks.");
                    } else {
                        throw DescriptiveError("Unrecognized node name \"" + node_name + "\"");
                    }
                }
            } else if (root_node_name == "defs") {
                if (seen_defs) {
                    throw DescriptiveError("Multiple <defs> nodes found.");
                }
                seen_defs = true;
                // Process defs node
                for (pugi::xml_node node : root_node.children()) {
                    std::string node_name = node.name();
                    if (node_name == "d") {
                        processDefinition(node, conf); // Function returns void, pointer is passed in instead
                    } else if (node_name == "c") { // Parse command
                        throw DescriptiveError("Command found inside <defs> tag.");
                    } else if (node_name == "f") {
                        throw DescriptiveError("Fork found inside <defs> tag.");
                    } else if (node_name == "b") {
                        throw DescriptiveError("Branches can only go inside forks.");
                    } else {
                        throw DescriptiveError("Unrecognized node name \"" + node_name + "\"");
                    }
                }
            } else {
                throw DescriptiveError("Invalid top-level node <" + root_node_name + ">. Only <main> and <defs> allowed");
            }
        }
        if (!seen_main) {
            throw DescriptiveError("No <main> node found.");
        }

        // Rule Generation
        int estAmt = estimateAmount(conf.sequence);
        std::cout << "Successfully parsed XML file.\n";
        if (estAmt > 1e5) {
            std::cout << "Estimated amount of rules to generate (before removal of duplicates): " << estAmt << "\n";
        }

        // Time to write the rules!
        auto writingStart = std::chrono::steady_clock::now();
        int iteration = 0;
        if (no_deduplication) {
            do {
                if (estAmt > 100'000 && iteration % 50'000 == 0) {
                    progressBar(static_cast<double>(iteration) / estAmt);
                }
                std::string s = getOutput(conf.sequence);
                if (s.empty()) {
                    s = ":";
                }
                outputFile.write(s.data(), s.length());
                outputFile.put('\n');
                iteration++;
            }
            while (incrementState(conf.sequence));
            auto writingEnd = std::chrono::steady_clock::now();
            std::cout << "\r" << std::string(terminalWidth(), ' ') << "\rWrote " << iteration << " rules in " << std::fixed << std::setprecision(2) << std::chrono::duration<double>(writingEnd - writingStart).count() << " seconds.\n";
        } else {
            std::unordered_set<std::string> set;
            set.reserve(estAmt);
            do {
                if (estAmt > 10'000 && iteration % 5'000 == 0) {
                    progressBar(static_cast<double>(iteration) / estAmt);
                }
                std::string s = getOutput(conf.sequence);
                if (s.empty()) {
                    s = ":";
                }
                if (set.insert(s).second) {
                    outputFile.write(s.data(), s.length());
                    outputFile.put('\n');
                }
                iteration++;
            }
            while (incrementState(conf.sequence));
            auto writingEnd = std::chrono::steady_clock::now();
            std::cout << "\r" << std::string(terminalWidth(), ' ') << "\rWrote " << set.size() << " rules in " << std::fixed << std::setprecision(2) << std::chrono::duration<double>(writingEnd - writingStart).count() << " seconds, ignoring " << estAmt - set.size() << " duplicates.\n";
        }

        outputFile.close();
    }

    catch (DescriptiveError& error) {
        std::cerr << "[Error] " << error.what() << "\n";
        for (std::string context : error.context) {
            std::cerr << "  ↳ " << context << "\n";
        }
        return 1;
    }

    return 0;

}
