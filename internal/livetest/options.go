package livetest

// Options parameterizes a run. The zero value builds the module in the current
// directory and runs every shape.
type Options struct {
	// Source is the module root to build the binary from. Default ".".
	Source string
	// Binary is a prebuilt gatekeeper binary; when set nothing is built.
	Binary string
	// TempParent is the directory the private working directory is created in.
	// Default: the system temporary directory.
	TempParent string

	// Shapes, when set, runs only the shapes whose name starts with one of these
	// prefixes. Setup and teardown still run; shapes that do not match are neither
	// run nor reported. A prefix that matches no shape fails the run.
	Shapes []string
}

func (o Options) withDefaults() Options {
	if o.Source == "" {
		o.Source = "."
	}
	return o
}
