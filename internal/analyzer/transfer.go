package analyzer

import (
	"maps"
	"strings"

	"github.com/n0bra1nce11/instra/internal/evidence"
)

// remote reports whether an operand of scp or rsync names another computer.
func remote(s string) bool {
	host, _, ok := strings.Cut(s, ":")
	return strings.Contains(s, "://") || ok && host != "" && !strings.Contains(host, "/")
}

// transfer reports the last operand as the destination of the others.
func (w *walker) transfer(name string, pos []word, sc scope, at attrs) {
	dest, sources := pos[len(pos)-1], pos[:len(pos)-1]
	for _, s := range sources {
		if remote(s.text) {
			w.download(s, sc, name, nil)
		}
	}
	if remote(dest.text) { // it changes another computer
		w.emit("process.invoke", "command", name, evidence.Explicit, sc, nil)
		return
	}
	intoDir := len(sources) > 1 || strings.HasSuffix(dest.text, "/") || dest.text == "."
	for _, s := range sources {
		one := maps.Clone(at)
		if i := strings.LastIndexByte(s.text, ':'); i >= 0 && s.resolved() {
			s.text = s.text[i+1:]
		}
		file, named := fileName(s)
		if name == "rsync" && strings.HasSuffix(s.text, "/") {
			named = false // only the contents of the directory are copied
		}
		switch {
		case intoDir && named:
			w.write(word{text: strings.TrimSuffix(dest.text, "/") + "/" + file, cert: weaker(dest.cert, evidence.Inferred), tilde: dest.tilde}, sc, one)
		case intoDir || s.glob:
			w.write(word{text: dest.text, cert: dest.cert, tilde: dest.tilde, under: true}, sc, one)
		default:
			if named {
				one["child"] = clean(file)
			}
			w.write(dest, sc, one)
		}
	}
}

func scp(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "cDFiJloPSX", "", false)
	if f.has("S") {
		w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"inline_code": "true"}) // another program connects
	}
	if len(pos) > 1 {
		w.transfer(name, pos, sc, attrs{"effect": "create", "via": name, "recursive": recursive(f.has("r"))})
	}
}

func sftp(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "BbcDFiJloPRSsX", "", false)
	if len(pos) == 2 && !f.has("b", "S", "D") && remote(pos[0].text) {
		w.transfer(name, pos, sc, attrs{"effect": "create", "via": name})
		return
	}
	w.invoke(name, args, sc)
}

func rsync(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "efTBM@", `rsh rsync-path exclude exclude-from include include-from files-from filter log-file log-file-format temp-dir partial-dir
		backup-dir suffix compare-dest copy-dest link-dest chmod chown usermap groupmap port password-file bwlimit timeout contimeout max-size min-size max-delete
		modify-window block-size address info debug out-format sockopts remote-option outbuf protocol iconv checksum-seed checksum-choice compress-choice
		compress-level skip-compress stop-after stop-at write-batch only-write-batch read-batch early-input max-alloc config dparam`, false)
	for _, o := range []string{"e", "rsh"} {
		for _, v := range f[o] {
			if program, _, _ := strings.Cut(strings.TrimSpace(v.text), " "); program != "ssh" && program != "/usr/bin/ssh" {
				w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"inline_code": "true"})
			}
		}
	}
	w.outputs(f, sc, name, "log-file")
	switch {
	case f.has("daemon", "read-batch"):
	case f.has("n", "dry-run", "list-only", "version", "V", "help"):
		w.known = true
	case len(pos) == 1:
		w.known = true // it only lists files
	case len(pos) > 1:
		if dest := pos[len(pos)-1]; !remote(dest.text) {
			for o := range f {
				if o == "remove-source-files" {
					for _, s := range pos[:len(pos)-1] {
						if !remote(s.text) {
							w.onPath("file.remove", s, sc, attrs{"effect": "remove", "via": name, "recursive": "true"})
						}
					}
				}
				if strings.HasPrefix(o, "del") {
					w.onPath("file.remove", dest, sc, attrs{"effect": "remove", "recursive": "true", "via": name})
				}
			}
		}
		w.transfer(name, pos, sc, attrs{"effect": "create", "via": name, "recursive": recursive(f.has("a", "r", "archive", "recursive"))})
	}
}

func ftp(w *walker, name string, args []word, sc scope) {
	for _, a := range args {
		if strings.Contains(a.text, "://") {
			w.download(a, sc, name, nil)
		}
	}
	w.invoke(name, args, sc)
}

func svn(w *walker, name string, args []word, sc scope) {
	_, pos := options(args, "rmF", "revision username password config-dir config-option depth set-depth message file encoding changelist native-eol", false)
	if len(pos) == 0 {
		return
	}
	switch pos[0].text {
	case "checkout", "co", "export":
		if len(pos) < 2 {
			return
		}
		w.download(pos[1], sc, name, nil)
		dest := urlFile(pos[1])
		if len(pos) > 2 {
			dest = pos[len(pos)-1]
		}
		w.write(dest, sc, attrs{"effect": "create", "via": name, "recursive": "true"})
	case "info", "list", "ls", "log", "status", "st", "help":
		w.known = true
	default:
		w.invoke(name, args, sc)
	}
}

func aria2(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "doixslkjmtUOSTGu", `dir out input-file log max-concurrent-downloads split min-split-size max-connection-per-server header user-agent referer
		load-cookies save-cookies all-proxy http-proxy https-proxy ftp-proxy all-proxy-user all-proxy-passwd http-proxy-user http-proxy-passwd http-user http-passwd
		ftp-user ftp-passwd checksum conf-path timeout connect-timeout retry-wait max-tries rpc-secret rpc-listen-port on-download-complete on-download-start
		on-download-stop on-download-error on-download-pause on-bt-download-complete max-overall-download-limit max-download-limit seed-time seed-ratio
		console-log-level log-level summary-interval ca-certificate certificate private-key select-file index-out torrent-file metalink-file`, false)
	for o := range f {
		if strings.HasPrefix(o, "on-") {
			w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"inline_code": "true"}) // it starts a program
			break
		}
	}
	if i, ok := f.get("i", "input-file"); ok {
		w.emit("net.download", "url", "addresses in "+clean(i.text), evidence.Unresolved, sc, attrs{"tool": name})
	}
	dir, hasDir := f.get("d", "dir")
	out, hasOut := f.get("o", "out")
	for _, u := range pos {
		if !strings.Contains(u.text, "://") && u.resolved() {
			w.emit("process.invoke", "command", name, evidence.Explicit, sc, attrs{"unclassified": "true"})
			continue
		}
		w.download(u, sc, name, nil)
		file := urlFile(u)
		if hasOut {
			file = out
		}
		w.write(inDir(dir, hasDir, file), sc, attrs{"effect": "create", "via": name})
	}
	w.outputs(f, sc, name, "l", "log", "save-cookies")
}

// netcat connects a program or the standard streams to an address.
func netcat(w *walker, name string, args []word, sc scope) {
	f, pos := options(args, "ecgGimopPqwxXsTIOV", `exec sh-exec lua-exec idle-timeout max-conns delay output hex-dump source-port source wait proxy proxy-type proxy-auth
		allow allowfile deny denyfile ssl-cert ssl-key ssl-trustfile ssl-ciphers ssl-servername ssl-alpn`, false)
	at := attrs{}
	if f.has("e", "c", "exec", "sh-exec", "lua-exec") {
		at["inline_code"] = "true"
	}
	if f.has("z") && len(at) == 0 {
		w.known = true // it only asks whether a port is open
		return
	}
	listens := f.has("l", "listen")
	if len(at) > 0 || listens || len(pos) < 2 {
		w.emit("process.invoke", "command", name, evidence.Explicit, sc, at)
	}
	w.outputs(f, sc, name, "output", "hex-dump")
	if len(pos) > 1 && !listens {
		w.download(word{text: pos[0].text + ":" + pos[1].text, cert: weaker(pos[0].cert, pos[1].cert)}, sc, name, nil)
	}
}
