package validate

import (
	"context"
	"io"
	"time"

	"github.com/mitchellh/cli"
	"github.com/spiffe/spire/cmd/spire-server/cli/run"
	commoncli "github.com/spiffe/spire/pkg/common/cli"
	"github.com/spiffe/spire/pkg/common/log"
	"github.com/spiffe/spire/pkg/server"
)

const (
	commandName       = "validate"
	validationTimeout = 30 * time.Second
)

func NewValidateCommand() cli.Command {
	return newValidateCommand(commoncli.DefaultEnv)
}

func newValidateCommand(env *commoncli.Env) *validateCommand {
	return &validateCommand{
		env: env,
	}
}

type validateCommand struct {
	env *commoncli.Env
}

// Help prints the server cmd usage
func (c *validateCommand) Help() string {
	return run.Help(commandName, c.env.Stderr)
}

func (c *validateCommand) Synopsis() string {
	return "Validates a SPIRE server configuration file"
}

func (c *validateCommand) Run(args []string) int {
	config, err := run.LoadConfigForValidation(commandName, args, []log.Option{log.WithOutputWriter(io.Discard)}, c.env.Stderr)
	if err != nil {
		// Ignore error since a failure to write to stderr cannot very well be reported
		_ = c.env.ErrPrintf("SPIRE server configuration file is invalid: %v\n", err)
		return 1
	}

	s := server.New(*config)

	ctx, cancel := context.WithTimeout(context.Background(), validationTimeout)
	defer cancel()

	pluginNotes, valid, err := s.ValidateConfig(ctx)
	if err != nil {
		_ = c.env.ErrPrintf("Could not validate configuration file: %v", err)
		return 1
	}

	if !valid {
		_ = c.env.ErrPrintf("SPIRE server configuration file is invalid.\nValidation errors:\n")
		printNotes(c.env.ErrPrintf, pluginNotes)
		return 1
	}

	_ = c.env.Println("SPIRE server configuration file is valid.")
	if hasNotes(pluginNotes) {
		// Plugins can report informational notes (e.g. about defaults being
		// applied) for a valid configuration.
		_ = c.env.Printf("Notes:\n")
		printNotes(c.env.Printf, pluginNotes)
	}
	return 0
}

func printNotes(printf func(format string, args ...any) error, pluginNotes map[string][]string) {
	for plugin, notes := range pluginNotes {
		if len(notes) == 0 {
			continue
		}

		_ = printf("\t%s:\n", plugin)

		for _, note := range notes {
			_ = printf("\t\t%s\n", note)
		}
	}
}

func hasNotes(pluginNotes map[string][]string) bool {
	for _, notes := range pluginNotes {
		if len(notes) != 0 {
			return true
		}
	}
	return false
}
