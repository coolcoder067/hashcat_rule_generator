from tabulate import tabulate
# Function, syntax
table=[
	[
		"Lowercase all letters",
		"low"
	],
	[
		"Uppercase all letters",
		"upp"
	],
	[
		"Toggle case of character at position (or all if no position given)",
		"tog [<position: Number>]"
	],
	[
		"Toggle character after the n'th instance of a separator",
		"tos <number: Number> <separator: Character>"
	],
	[
		"Title Case. Lowercase everything, then capitalize first letter and after separator (default space)",
		"tit [<separator: Character>]"
	],
	[
		"Duplicate a section of the word (default 1 time, max 9). If positive, number_of_letters counts from start, if negative, number_of_letters counts from end, and if 0, number_of_letters specifies the entire word. Appended to the end of the section that was duplicated.",
		"dup <number_of_letters: NumberNegativeAllowed> [<number_of_times: NumberNonZero>]"
	],
	[
		"Duplicate every character",
		"dua"
	],
	[
		"Reverse",
		"rev"
	],
	[
		"Mirror (Duplicate, reverse, and append)",
		"mir"
	],
	[
		"Move first character to end, default one time",
		"mfl [<number_of_times: NumberNonZero>]"
	],
	[
		"Move last character to start, default one time",
		"mlf [<number_of_times: NumberNonZero>]"
	],
	[
		"Insert string at position (-1 for last)",
		"ins <to_insert: String> <position: NumberOrNegative1>"
	],
	[
		"Insert character at position (-1 for last)",
		"inc <to_insert: Character> <position: NumberOrNegative1>"
	],
	[
		"Delete number of characters at position (-1 for end). If 0 specified for number, all from <position> onward deleted",
		"del <number: Number> <position: NumberOrNegative1>"
	],
	[
		"Delete all of a character class (l: lowercase, u: uppercase, d: digits, s: symbols)",
		"dec l|u|d|s"
	],
	[
		"Replace all instances of <to_be_replaced> with <replacement>",
		"rep <to_be_replaced: Character> <replacement: Character>"
	],
	[
		"Purge all of that character",
		"pur <character: Character>"
	],
	# Functions not available in JTR
	[
		"Swap characters in the two positions. -1 and -2 swaps the last two positions (these are the only negative numbers allowed).",
		"swa <position_1: NumberNegativeAllowed> <position_2: NumberNegativeAllowed>"
	],
	[
		"Increment by 1 ASCII value",
		"asi <position: Number>"
	],
	[
		"Decrement by 1 ASCII value",
		"asd <position: Number>"
	],
	[
		"Replace with the character in front (N=N+1)",
		"ref <position: Number>"
	],
	[
		"Replace with the character behind (N=N-1)",
		"reb <position: Number>"
	],
	[
		"Custom command: append exactly the string given (careful!)",
		"cus <command: RawString>"
	]
]

# TODO: Character classes for insertions

headers=["Command", "Syntax"]
maxcolwidths=[70,50]
print(tabulate(table, headers=headers, maxcolwidths=maxcolwidths, tablefmt="fancy_grid"))






