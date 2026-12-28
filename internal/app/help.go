package app

import (
	"fmt"
	"strings"
)

const usageLines = `usage: zonewant check [options] ZONEFILE
       zonewant import [options] DOMAIN [NAME...]
       zonewant help | completions SHELL | man | --version
`

const exitCodes = `Exit codes:
  0  every name server answered, and everything is as the file says
  1  something differs, or a name server does not serve the zone
  2  wrong usage
  3  something could not be checked, or the network answers in the place of the name servers
  130 and 143 when stopped by Ctrl-C or a termination signal
`

func help(arguments []string) string {
	if len(arguments) > 0 {
		switch arguments[0] {
		case commandCheck:
			return commandHelp("check", "zonewant check [options] ZONEFILE", "Compares the answers of every name server of the zone with a zone file.", "zonewant check example.com.zone --ignore _acme-challenge")
		case commandImport:
			return commandHelp("import", "zonewant import [options] DOMAIN [NAME...]", "Writes a zone file from what the name servers answer for the names. The zone itself is always asked.", "zonewant import example.com www mail _dmarc > example.com.zone")
		}
	}

	return usageLines + `
  check        compare the name servers of a zone with a zone file
  import       write a zone file from what the name servers answer
  completions  print a completion script for bash, zsh or fish
  man          print the manual page
  help COMMAND the options of a command

  -h, --help   print this help
  --version    print the version

` + exitCodes + `
Example: zonewant check example.com.zone
`
}

func commandHelp(command, usage, about, example string) string {
	var out strings.Builder

	fmt.Fprintf(&out, "usage: %s\n\n%s\n\n", usage, about)

	for _, each := range definitions() {
		if each.applies(command) {
			fmt.Fprintf(&out, "  --%s\n      %s\n", withArgument(each), each.help)
		}
	}

	fmt.Fprintf(&out, "  -h, --help\n      print this help\n\n%s\nExample: %s\n", exitCodes, example)

	return out.String()
}

func withArgument(each definition) string {
	if each.argument == "" {
		return each.name
	}

	return each.name + " " + each.argument
}

func optionNames(command string) []string {
	var names []string

	for _, each := range definitions() {
		if each.applies(command) {
			names = append(names, "--"+each.name)
		}
	}

	return append(names, "--help")
}

func runCompletions(arguments []string, streams Streams) int {
	if len(arguments) != 1 {
		return usageError(streams, "completions takes one of bash, zsh, fish")
	}

	check, imported := strings.Join(optionNames("check"), " "), strings.Join(optionNames("import"), " ")

	switch arguments[0] {
	case "bash":
		return printAll(streams, fmt.Sprintf(`_zonewant() {
  local word=${COMP_WORDS[COMP_CWORD]}
  case ${COMP_WORDS[1]} in
    check) COMPREPLY=($(compgen -W '%s' -- "$word")) ;;
    import) COMPREPLY=($(compgen -W '%s' -- "$word")) ;;
    completions) COMPREPLY=($(compgen -W 'bash zsh fish' -- "$word")) ;;
    *) COMPREPLY=($(compgen -W 'check import completions man help --help --version' -- "$word")) ;;
  esac
}
complete -F _zonewant zonewant
`, check, imported))
	case "zsh":
		return printAll(streams, fmt.Sprintf(`#compdef zonewant
_zonewant() {
  case $words[2] in
    check) _arguments '*:zone file:_files' %s ;;
    import) _arguments %s ;;
    completions) _values shell bash zsh fish ;;
    *) _values command check import completions man help ;;
  esac
}
_zonewant "$@"
`, zshSpecs("check"), zshSpecs("import")))
	case "fish":
		return printAll(streams, fish())
	default:
		return usageError(streams, fmt.Sprintf("unknown shell %q: use bash, zsh or fish", arguments[0]))
	}
}

func zshSpecs(command string) string {
	var specs []string

	for _, each := range definitions() {
		if !each.applies(command) {
			continue
		}

		if each.argument == "" {
			specs = append(specs, "'--"+each.name+"'")
		} else {
			action := ""
			if each.argument == fileArgument {
				action = "_files"
			}

			specs = append(specs, "'--"+each.name+"=:"+each.argument+":"+action+"'")
		}
	}

	return strings.Join(append(specs, "'--help'"), " ")
}

func fish() string {
	var out strings.Builder

	out.WriteString("complete -c zonewant -f -n '__fish_use_subcommand' -a 'check import completions man help'\n")

	for _, command := range []string{"check", "import"} {
		for _, each := range definitions() {
			if each.applies(command) {
				required := ""
				if each.argument != "" {
					required = " -r"
				}

				fmt.Fprintf(&out, "complete -c zonewant -n '__fish_seen_subcommand_from %s' -l %s%s\n", command, each.name, required)
			}
		}
	}

	out.WriteString("complete -c zonewant -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish'\n")

	return out.String()
}

func manual(version string) string {
	var out strings.Builder

	fmt.Fprintf(&out, ".TH ZONEWANT 1 \"\" \"zonewant %s\"\n.SH NAME\nzonewant \\- compare what the name servers of a domain answer with a zone file\n", strings.ReplaceAll(version, "-", "\\-"))
	out.WriteString(".SH SYNOPSIS\n.B zonewant check\n[options] ZONEFILE\n.br\n.B zonewant import\n[options] DOMAIN [NAME...]\n")
	out.WriteString(".SH DESCRIPTION\nAsks every name server of the zone, directly and without recursion, and compares the answers with the file. It uses no account at a provider and changes nothing.\n")

	for _, command := range []string{"check", "import"} {
		fmt.Fprintf(&out, ".SH OPTIONS OF %s\n", strings.ToUpper(command))

		for _, each := range definitions() {
			if each.applies(command) {
				fmt.Fprintf(&out, ".TP\n.B \\-\\-%s\n%s\n", strings.ReplaceAll(withArgument(each), "-", "\\-"), strings.ReplaceAll(each.help, "-", "\\-"))
			}
		}
	}

	out.WriteString(".SH EXIT STATUS\n.TP\n0\nevery name server answered and everything is as the file says\n.TP\n1\nsomething differs or a name server does not serve the zone\n.TP\n2\nwrong usage\n.TP\n3\nsomething could not be checked\n")

	return out.String()
}
