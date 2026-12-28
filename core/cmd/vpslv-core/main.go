package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"vps-logs-viewer/core/internal/diff"
	"vps-logs-viewer/core/internal/model"
	"vps-logs-viewer/core/internal/redact"
	"vps-logs-viewer/core/internal/rpc"
	"vps-logs-viewer/core/internal/scan"
	"vps-logs-viewer/core/internal/storage"
	"vps-logs-viewer/core/internal/transport"
)

const version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		runScan(os.Args[2:])
	case "rpc":
		runRPC()
	case "diff":
		runDiff(os.Args[2:])
	case "version":
		fmt.Printf("vpslv-core %s (schema %s)\n", version, model.SchemaVersion)
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "неизвестная команда: %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "vpslv-core — read-only security audit of a VPS/VDS over SSH")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Использование:")
	fmt.Fprintln(os.Stderr, "  vpslv-core scan <ssh-alias> [--json] [--out file] [--redact] [--timeout 10s]")
	fmt.Fprintln(os.Stderr, "  vpslv-core diff <base-snapshot-id> <new-snapshot-id> [--json]")
	fmt.Fprintln(os.Stderr, "  vpslv-core rpc")
	fmt.Fprintln(os.Stderr, "  vpslv-core version")
}

func runRPC() {
	dbPath, err := storage.ResolvePath()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка пути базы данных:", err)
		os.Exit(1)
	}
	store, err := storage.Open(dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка базы данных:", err)
		os.Exit(1)
	}

	srv := rpc.NewServer(version, nil, store)
	serveErr := srv.Serve(context.Background(), os.Stdin, os.Stdout)
	closeErr := store.Close()
	if serveErr != nil {
		fmt.Fprintln(os.Stderr, "ошибка rpc:", serveErr)
		os.Exit(1)
	}
	if closeErr != nil {
		fmt.Fprintln(os.Stderr, "ошибка закрытия базы данных:", closeErr)
		os.Exit(1)
	}
}

func runDiff(args []string) {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "вывести сравнение в JSON")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Использование: vpslv-core diff <base-snapshot-id> <new-snapshot-id> [--json]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(reorderScanArgs(args))
	if fs.NArg() != 2 {
		fs.Usage()
		os.Exit(2)
	}

	dbPath, err := storage.ResolvePath()
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка пути базы данных:", err)
		os.Exit(1)
	}
	store, err := storage.Open(dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка базы данных:", err)
		os.Exit(1)
	}
	defer func() { _ = store.Close() }()

	base, err := store.GetSnapshot(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка базового снимка:", err)
		os.Exit(1)
	}
	next, err := store.GetSnapshot(fs.Arg(1))
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка нового снимка:", err)
		os.Exit(1)
	}
	result, err := diff.Compare(base, next)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка сравнения:", err)
		os.Exit(1)
	}

	if *jsonOut {
		data, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка сериализации:", err)
			os.Exit(1)
		}
		fmt.Println(string(data))
		return
	}
	printHumanDiff(result)
}

func printHumanDiff(r *diff.Result) {
	fmt.Printf("Сравнение: %s -> %s (%s)\n", r.BaseSnapshotID, r.NewSnapshotID, r.Server)
	if r.Status.Changed {
		fmt.Printf("Статус: %s -> %s\n", r.Status.Base, r.Status.New)
	} else {
		fmt.Printf("Статус без изменений: %s\n", r.Status.New)
	}
	fmt.Printf("Находки: новых %d, исчезло %d, изменилось %d\n",
		len(r.Findings.Added), len(r.Findings.Removed), len(r.Findings.Changed))
	for _, f := range r.Findings.Added {
		fmt.Printf("  [+] [%s] %s (%s)\n", f.Severity, f.Title, f.RuleID)
	}
	for _, f := range r.Findings.Removed {
		fmt.Printf("  [-] [%s] %s (%s)\n", f.Severity, f.Title, f.RuleID)
	}
	for _, ch := range r.Findings.Changed {
		fmt.Printf("  [~] %s (%s): %s -> %s\n", ch.New.Title, ch.RuleID, ch.Old.Severity, ch.New.Severity)
	}
	if len(r.Facts) > 0 {
		fmt.Printf("Изменения фактов (%d):\n", len(r.Facts))
		for _, f := range r.Facts {
			switch f.Change {
			case "added":
				fmt.Printf("  [+] %s / %s: %s\n", f.Category, f.Name, f.New)
			case "removed":
				fmt.Printf("  [-] %s / %s: было %s\n", f.Category, f.Name, f.Old)
			case "changed":
				fmt.Printf("  [~] %s / %s: %s -> %s\n", f.Category, f.Name, f.Old, f.New)
			default:
				fmt.Printf("  [?] %s / %s: %s -> %s (%s)\n", f.Category, f.Name, f.Old, f.New, f.Note)
			}
		}
	}
	if len(r.Warnings) > 0 {
		fmt.Println("Предупреждения:")
		for _, w := range r.Warnings {
			fmt.Printf("  ! %s\n", w)
		}
	}
}

func runScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "вывести снимок в JSON")
	outPath := fs.String("out", "", "сохранить JSON-снимок в файл")
	doRedact := fs.Bool("redact", false, "заменить IP-адреса и SSH-ключи в выводе")
	timeout := fs.Duration("timeout", 10*time.Second, "таймаут подключения SSH")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "Использование: vpslv-core scan <ssh-alias> [--json] [--out file] [--redact] [--timeout 10s]")
		fs.PrintDefaults()
	}
	_ = fs.Parse(reorderScanArgs(args))

	if fs.NArg() != 1 {
		fs.Usage()
		os.Exit(2)
	}
	target := fs.Arg(0)

	t := transport.NewSystemSSH(*timeout)
	snap, err := scan.Run(context.Background(), t, scan.Options{Target: target, Timeout: *timeout})
	if err != nil {
		fmt.Fprintln(os.Stderr, "ошибка:", err)
		os.Exit(1)
	}

	if *outPath != "" {
		data, err := json.MarshalIndent(snap, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка сериализации:", err)
			os.Exit(1)
		}
		if *doRedact {
			data = redact.JSON(data)
		}
		if err := os.WriteFile(*outPath, append(data, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "ошибка записи:", err)
			os.Exit(1)
		}
	}

	if *jsonOut {
		data, err := json.MarshalIndent(snap, "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, "ошибка сериализации:", err)
			os.Exit(1)
		}
		if *doRedact {
			data = redact.JSON(data)
		}
		fmt.Println(string(data))
		return
	}
	printHuman(snap, *doRedact)
}

// reorderScanArgs allows the target alias to appear before flags, unlike the
// standard flag package which stops parsing at the first positional argument.
func reorderScanArgs(args []string) []string {
	var flags, positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			switch name {
			case "out", "timeout":
				if i+1 < len(args) {
					i++
					flags = append(flags, args[i])
				}
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}

func printHuman(s *model.Snapshot, doRedact bool) {
	fmt.Printf("Сервер: %s\n", s.Server)
	if s.System.OS != "" {
		fmt.Printf("ОС: %s", s.System.OS)
		if s.System.OSID != "" || s.System.OSVersion != "" {
			fmt.Printf(" (%s %s)", s.System.OSID, s.System.OSVersion)
		}
		fmt.Println()
	}
	if s.System.Kernel != "" {
		fmt.Printf("Ядро: %s\n", s.System.Kernel)
	}
	fmt.Printf("Статус: %s\n", statusLabel(s.Summary.Status))
	fmt.Printf("Найдено: %d (critical %d, high %d, medium %d, low %d, info %d)\n",
		len(s.Findings),
		s.Summary.Counts["critical"], s.Summary.Counts["high"], s.Summary.Counts["medium"],
		s.Summary.Counts["low"], s.Summary.Counts["info"])
	fmt.Printf("Портов: %d | shell-пользователей: %d | контейнеров: %d | событий: %d\n",
		len(s.Facts.OpenPorts), len(s.Facts.Users.ShellUsers), len(s.Facts.Docker.Containers), s.Summary.Events)
	if s.Partial {
		fmt.Printf("Частичный снимок: %s\n", strings.Join(s.PartialReasons, "; "))
	}

	for _, f := range s.Findings {
		title, summary, rec := f.Title, f.Summary, f.Recommendation
		ev := append([]string(nil), f.Evidence...)
		if doRedact {
			title = redact.String(title)
			summary = redact.String(summary)
			rec = redact.String(rec)
			for i := range ev {
				ev[i] = redact.String(ev[i])
			}
		}
		fmt.Printf("\n[%s] %s (%s)\n", f.Severity, title, f.RuleID)
		fmt.Printf("  %s\n", summary)
		if len(ev) > 0 {
			fmt.Printf("  Доказательства: %s\n", strings.Join(ev, "; "))
		}
		if rec != "" {
			fmt.Printf("  Рекомендация: %s\n", rec)
		}
	}
	if len(s.Findings) == 0 {
		fmt.Println("\nПроблем не найдено.")
	}
}

func statusLabel(status string) string {
	switch status {
	case "risk":
		return "risk (есть серьёзные риски)"
	case "attention":
		return "attention (нужно внимание)"
	case "ok":
		return "ok (критичных находок нет)"
	default:
		return status
	}
}
