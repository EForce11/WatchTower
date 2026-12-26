package capability

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func pass() error { return nil }

func fail(msg string) func() error {
	return func() error { return errors.New(msg) }
}

func TestRunMapsChecks(t *testing.T) {
	tests := []struct {
		name string
		p    Prober
		want Report
		lvl  Status
	}{
		{
			name: "all pass",
			p:    Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass},
			want: Report{
				NFTables:   Check{Name: "nf_tables", Status: StatusOK},
				FloodExprs: Check{Name: "flood_exprs", Status: StatusOK},
				Pidfd:      Check{Name: "pidfd", Status: StatusOK},
				Isolation:  Check{Name: "thread_isolation", Status: StatusOK},
				Procfs:     Check{Name: "private_procfs", Status: StatusOK},
				KillRights: Check{Name: "kill_rights", Status: StatusOK},
			},
			lvl: StatusOK,
		},
		{
			name: "flood fails",
			p:    Prober{NFT: pass, Flood: fail("no connlimit"), Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass},
			want: Report{
				NFTables:   Check{Name: "nf_tables", Status: StatusOK},
				FloodExprs: Check{Name: "flood_exprs", Status: StatusDegraded, Reason: "no connlimit"},
				Pidfd:      Check{Name: "pidfd", Status: StatusOK},
				Isolation:  Check{Name: "thread_isolation", Status: StatusOK},
				Procfs:     Check{Name: "private_procfs", Status: StatusOK},
				KillRights: Check{Name: "kill_rights", Status: StatusOK},
			},
			lvl: StatusDegraded,
		},
		{
			name: "pidfd fails",
			p:    Prober{NFT: pass, Flood: pass, Pidfd: fail("not implemented"), Isolation: pass, Procfs: pass, KillRights: pass},
			want: Report{
				NFTables:   Check{Name: "nf_tables", Status: StatusOK},
				FloodExprs: Check{Name: "flood_exprs", Status: StatusOK},
				Pidfd:      Check{Name: "pidfd", Status: StatusDegraded, Reason: "not implemented"},
				Isolation:  Check{Name: "thread_isolation", Status: StatusOK},
				Procfs:     Check{Name: "private_procfs", Status: StatusOK},
				KillRights: Check{Name: "kill_rights", Status: StatusOK},
			},
			lvl: StatusDegraded,
		},
		{
			name: "isolation fails",
			p:    Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: fail("not permitted"), Procfs: pass, KillRights: pass},
			want: Report{
				NFTables:   Check{Name: "nf_tables", Status: StatusOK},
				FloodExprs: Check{Name: "flood_exprs", Status: StatusOK},
				Pidfd:      Check{Name: "pidfd", Status: StatusOK},
				Isolation:  Check{Name: "thread_isolation", Status: StatusDegraded, Reason: "not permitted"},
				Procfs:     Check{Name: "private_procfs", Status: StatusOK},
				KillRights: Check{Name: "kill_rights", Status: StatusOK},
			},
			lvl: StatusDegraded,
		},
		{
			name: "no procfs of its own",
			p:    Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: fail("not permitted"), KillRights: pass},
			want: Report{
				NFTables:   Check{Name: "nf_tables", Status: StatusOK},
				FloodExprs: Check{Name: "flood_exprs", Status: StatusOK},
				Pidfd:      Check{Name: "pidfd", Status: StatusOK},
				Isolation:  Check{Name: "thread_isolation", Status: StatusOK},
				Procfs:     Check{Name: "private_procfs", Status: StatusDegraded, Reason: "not permitted"},
				KillRights: Check{Name: "kill_rights", Status: StatusOK},
			},
			lvl: StatusDegraded,
		},
		{
			name: "no right to kill",
			p:    Prober{NFT: pass, Flood: pass, Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: fail("not permitted")},
			want: Report{
				NFTables:   Check{Name: "nf_tables", Status: StatusOK},
				FloodExprs: Check{Name: "flood_exprs", Status: StatusOK},
				Pidfd:      Check{Name: "pidfd", Status: StatusOK},
				Isolation:  Check{Name: "thread_isolation", Status: StatusOK},
				Procfs:     Check{Name: "private_procfs", Status: StatusOK},
				KillRights: Check{Name: "kill_rights", Status: StatusDegraded, Reason: "not permitted"},
			},
			lvl: StatusDegraded,
		},
		{
			name: "nf_tables fails",
			p: Prober{
				NFT:   fail("no permission"),
				Flood: func() error { t.Error("flood probe ran without nf_tables"); return nil },
				Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass,
			},
			want: Report{
				NFTables:   Check{Name: "nf_tables", Status: StatusUnavailable, Reason: "no permission"},
				FloodExprs: Check{Name: "flood_exprs", Status: StatusDegraded, Reason: "not checked: nf_tables unavailable: no permission"},
				Pidfd:      Check{Name: "pidfd", Status: StatusOK},
				Isolation:  Check{Name: "thread_isolation", Status: StatusOK},
				Procfs:     Check{Name: "private_procfs", Status: StatusOK},
				KillRights: Check{Name: "kill_rights", Status: StatusOK},
			},
			lvl: StatusUnavailable,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.p.Run()
			if got != tt.want {
				t.Fatalf("report = %+v\nwant     %+v", got, tt.want)
			}
			if got.Level() != tt.lvl {
				t.Fatalf("level = %q, want %q", got.Level(), tt.lvl)
			}
			if !got.Complete() {
				t.Fatal("a report from Run must be complete")
			}
		})
	}
}

// netlink joins one error per message with newlines; doctor and the daemon's
// responses promise a single line.
func TestRunReasonIsOneLine(t *testing.T) {
	r := Prober{
		NFT:   pass,
		Flood: func() error { return errors.Join(errors.New("first"), errors.New("second")) },
		Pidfd: pass, Isolation: pass, Procfs: pass, KillRights: pass,
	}.Run()
	if r.FloodExprs.Reason != "first; second" {
		t.Fatalf("reason = %q", r.FloodExprs.Reason)
	}
}

func TestZeroReport(t *testing.T) {
	var r Report
	if r.Complete() {
		t.Fatal("zero report must not be complete")
	}
	if r.Level() != StatusUnavailable {
		t.Fatalf("level = %q, want unavailable", r.Level())
	}
	partial := Report{NFTables: Check{Status: StatusOK}, FloodExprs: Check{Status: StatusOK}}
	if partial.Complete() || partial.Level() != StatusDegraded {
		t.Fatalf("partial: complete=%v level=%q", partial.Complete(), partial.Level())
	}
}

func TestDefaultProberIsolation(t *testing.T) {
	if err := DefaultProber().Isolation(); err != nil {
		t.Fatalf("isolation probe: %v", err)
	}
}

func TestDefaultProberPidfd(t *testing.T) {
	if err := DefaultProber().Pidfd(); err != nil {
		t.Fatalf("pidfd probe: %v", err)
	}
}

func TestKillRights(t *testing.T) {
	const all = 1<<unix.CAP_KILL | 1<<unix.CAP_SYS_PTRACE | 1<<unix.CAP_DAC_READ_SEARCH | 1<<unix.CAP_FOWNER
	if err := killRights(all); err != nil {
		t.Error(err)
	}
	if err := killRights(all&^(1<<unix.CAP_DAC_READ_SEARCH) | 1<<unix.CAP_DAC_OVERRIDE); err != nil {
		t.Errorf("CAP_DAC_OVERRIDE is enough to read: %v", err)
	}
	for name, c := range map[string]int{
		"CAP_KILL": unix.CAP_KILL, "CAP_SYS_PTRACE": unix.CAP_SYS_PTRACE,
		"CAP_DAC_READ_SEARCH": unix.CAP_DAC_READ_SEARCH, "CAP_FOWNER": unix.CAP_FOWNER,
	} {
		if err := killRights(all &^ (1 << c)); err == nil || strings.Count(err.Error(), "CAP_") != 1 || !strings.Contains(err.Error(), name+" ") {
			t.Errorf("without %s: %v", name, err)
		}
	}
}
