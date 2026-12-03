package vfs

import "time"

// WorldManifest defines the declarative YAML schema for a puzzle act (e.g. worlds/act1.yaml).
type WorldManifest struct {
	World     WorldMeta     `yaml:"world"`
	Processes []ProcessSpec `yaml:"processes"`
	Sockets   []SocketSpec  `yaml:"sockets,omitempty"`
	Hooks     []HookSpec    `yaml:"hooks"`
	Files     []NodeSpec    `yaml:"files"`
}

// WorldMeta describes session defaults, lore metadata, and optional SOC drill configuration for a world.
type WorldMeta struct {
	ID               string            `yaml:"id"`
	Title            string            `yaml:"title"`
	Act              int               `yaml:"act"`
	Hostname         string            `yaml:"hostname"`
	DefaultUser      string            `yaml:"default_user"`
	DefaultUID       uint32            `yaml:"default_uid"`
	DefaultGID       uint32            `yaml:"default_gid"`
	HomeDir          string            `yaml:"home_dir"`
	BootTime         time.Time         `yaml:"boot_time"`
	MOTD             string            `yaml:"motd"`
	Env              map[string]string `yaml:"env"`
	Difficulty       string            `yaml:"difficulty,omitempty"`
	Category         string            `yaml:"category,omitempty"`
	EstimatedMinutes int               `yaml:"estimated_minutes,omitempty"`
	Brief            string            `yaml:"brief,omitempty"`
	Hints            []HintSpec        `yaml:"hints,omitempty"`
	ReportFields     []ReportFieldSpec `yaml:"report_fields,omitempty"`
	Evaluation       *EvaluationSpec   `yaml:"evaluation,omitempty"`
}

// HintSpec defines a progressive hint for a scenario drill.
type HintSpec struct {
	Level int    `yaml:"level"`
	Title string `yaml:"title"`
	Body  string `yaml:"body"`
}

// ReportFieldSpec defines an incident report input field presented to the analyst.
type ReportFieldSpec struct {
	ID          string `yaml:"id"`
	Label       string `yaml:"label"`
	Placeholder string `yaml:"placeholder,omitempty"`
	Kind        string `yaml:"kind,omitempty"`
}

// SocketSpec describes an initial virtual network socket exposed via ss/netstat and /proc/net.
type SocketSpec struct {
	Proto      string `yaml:"proto"`
	LocalAddr  string `yaml:"local_addr"`
	RemoteAddr string `yaml:"remote_addr"`
	State      string `yaml:"state"`
	PID        int    `yaml:"pid"`
	Program    string `yaml:"program,omitempty"`
}

// EvaluationSpec defines automated grading rules for a scenario drill.
type EvaluationSpec struct {
	IOCs                 []IOCCheckSpec `yaml:"iocs,omitempty"`
	RequiredKilledPIDs   []int          `yaml:"required_killed_pids,omitempty"`
	ProtectedPIDs        []int          `yaml:"protected_pids,omitempty"`
	RequiredRemovedPaths []string       `yaml:"required_removed_paths,omitempty"`
}

// IOCCheckSpec defines expected answers for a single incident report field.
type IOCCheckSpec struct {
	FieldID   string   `yaml:"field_id"`
	Label     string   `yaml:"label"`
	Expected  []string `yaml:"expected"`
	MatchMode string   `yaml:"match_mode,omitempty"` // e.g. "exact", "contains", "case_insensitive"
}

// ProcessSpec describes an initial virtual process exposed via /proc and ps/kill.
type ProcessSpec struct {
	PID        int       `yaml:"pid"`
	PPID       int       `yaml:"ppid"`
	UID        uint32    `yaml:"uid"`
	User       string    `yaml:"user"`
	TTY        string    `yaml:"tty"`
	State      string    `yaml:"state"`
	StartTime  time.Time `yaml:"start_time"`
	Command    string    `yaml:"command"`
	Protected  bool      `yaml:"protected"`
	HookOnKill string    `yaml:"hook_on_kill,omitempty"`
}

// HookSpec describes a narrative or dynamic /proc trigger inside the world.
type HookSpec struct {
	ID          string `yaml:"id"`
	Kind        string `yaml:"kind"`
	Description string `yaml:"description"`
	Trigger     string `yaml:"trigger"`
	UnlockPath  string `yaml:"unlock_path,omitempty"`
	UnlockMode  string `yaml:"unlock_mode,omitempty"`
	Message     string `yaml:"message,omitempty"`
}

// NodeSpec declares an initial inode in the immutable base world.
type NodeSpec struct {
	Path          string    `yaml:"path"`
	Type          string    `yaml:"type"` // "dir", "file", "symlink", "dynamic"
	Mode          string    `yaml:"mode"` // octal string, e.g. "0644"
	UID           uint32    `yaml:"uid"`
	GID           uint32    `yaml:"gid"`
	ModTime       time.Time `yaml:"mtime"`
	Content       string    `yaml:"content,omitempty"`
	ContentBase64 string    `yaml:"content_base64,omitempty"`
	Target        string    `yaml:"target,omitempty"`
	HookID        string    `yaml:"hook_id,omitempty"`
}
