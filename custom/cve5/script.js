// Package URL -> the legacy CVE 5.x identifiers (collectionURL + packageName).
const purlLegacyTypes = {
    'alpm': {collection: 'https://archlinux.org/packages', name: 'name'},
    'apk': {collection: 'https://pkgs.alpinelinux.org', name: 'name'},
    'bazel': {collection: 'https://bcr.bazel.build', name: 'name'},
    'bitbucket': {collection: 'https://bitbucket.org', name: 'path'},
    'bitnami': {collection: 'https://downloads.bitnami.com/files/stacksmith', name: 'name'},
    'brew': {collection: 'https://brew.sh/', name: 'path'},
    'cargo': {collection: 'https://crates.io', name: 'name'},
    'chrome-extension': {collection: 'https://chrome.google.com/webstore', name: 'name'},
    'cocoapods': {collection: 'https://cocoapods.org', name: 'name'},
    'composer': {collection: 'https://packagist.org', name: 'path'},
    'conan': {collection: 'https://conan.io/center', name: 'path'},
    'conda': {collection: 'https://anaconda.org/anaconda/repo', name: 'name'},
    'cpan': {collection: 'https://cpan.org/modules', name: 'name'},
    'cran': {collection: 'https://cran.r-project.org', name: 'name'},
    'deb': {
        collection: {
            'debian': 'https://packages.debian.org',
            'ubuntu': 'https://packages.ubuntu.com'
        },
        name: 'name'
    },
    'docker': {collection: 'https://hub.docker.com', name: 'path'},
    'gem': {collection: 'https://rubygems.org', name: 'name'},
    'github': {collection: 'https://github.com', name: 'path'},
    'gitlab': {collection: 'https://gitlab.com/explore', name: 'path'},
    'golang': {collection: 'https://golang.org/pkg', name: 'path'},
    'hackage': {collection: 'https://hackage.haskell.org', name: 'name'},
    'hex': {collection: 'https://repo.hex.pm', name: 'name'},
    'huggingface': {collection: 'https://huggingface.co', name: 'path'},
    'julia': {collection: 'https://juliahub.com', name: 'name'},
    'luarocks': {collection: 'https://luarocks.org', name: 'path'},
    'maven': {collection: 'https://repo.maven.apache.org/maven2', name: 'group'},
    'npm': {collection: 'https://registry.npmjs.org', name: 'path'},
    'nuget': {collection: 'https://nuget.org/packages', name: 'name'},
    'opam': {collection: 'https://opam.ocaml.org/packages', name: 'name'},
    'pub': {collection: 'https://pub.dev', name: 'name'},
    'pypi': {collection: 'https://pypi.python.org', name: 'name'},
    'rpm': {
        collection: {
            'redhat': 'https://access.redhat.com/downloads/content/package-browser',
            'fedora': 'https://packages.fedoraproject.org',
            'opensuse': 'https://software.opensuse.org',
            'suse': 'https://software.opensuse.org'
        },
        name: 'name'
    },
    'vcpkg': {collection: 'https://github.com/microsoft/vcpkg', name: 'name'},
    'vscode-extension': {collection: 'https://marketplace.visualstudio.com', name: 'path'}
};

// The purl type and namespace come from the user. A type is letters, digits,
// '.', '+' and '-', so "constructor" is a valid one, and a namespace may be
// anything, "__proto__" included. Look the tables up by own key only, or
// pkg:constructor/x finds Object.prototype.constructor.
function ownEntry(table, key) {
    return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;
}

// Returns a parsed PackageURL, or null when the string is not a purl (yet)
function purlParserClass() {
    if (typeof PackageURL !== 'undefined') {
        return PackageURL;
    }
    if (typeof require === 'function') {
        return require('packageurl-js').PackageURL;
    }
    return null;
}

function parsePurl(purlString) {
    const parser = purlString && purlParserClass();
    if (!parser) {
        return null;
    }
    try {
        return parser.fromString(String(purlString).trim());
    } catch (e) {
        return null;
    }
}

// Returns {collectionURL, packageName}, or null when nothing can be derived.
function purlToLegacyIdentifiers(purlString) {
    const purl = parsePurl(purlString);
    if (!purl) {
        return null;
    }
    const rule = ownEntry(purlLegacyTypes, purl.type);
    if (!rule) {
        return null;
    }
    // The collection URL is derived from the type and in some cases (deb, rpm) the PURL namespace.
    const collectionURL = typeof rule.collection === 'string'
        ? rule.collection
        : (purl.namespace ? ownEntry(rule.collection, purl.namespace) : undefined);
    if (typeof collectionURL !== 'string' || !collectionURL) {
        return null;
    }
    // Types whose namespace is optional (npm scopes, docker/conan/brew/luarocks
    // namespaces) fall back to the bare name; packageurl-js has already
    // rejected a missing namespace for the types that require one.
    let packageName;
    if (rule.name === 'group') {
        if (!purl.namespace) {
            return null;
        }
        packageName = purl.namespace + ':' + purl.name;
    } else if (rule.name === 'path' && purl.namespace) {
        packageName = purl.namespace + '/' + purl.name;
    } else {
        packageName = purl.name;
    }
    return {
        collectionURL: collectionURL,
        packageName: packageName
    };
}

// The distinct product names, prepended to the title when the record is published.
function getProductListNoVendor(cve) {
    var lines = [];
    for (var affected of cve.containers.cna.affected) {
        if (!lines.includes(affected.product)) {
            lines.push(affected.product);
        }
    }
    return lines.join(", ");
}

// Whether the title already names the product, judged by the word "Apache" anywhere in it.
// A whole word is required,
// so that identifiers such as ApacheHttpClient do not count as the product name.
function titleNamesProduct(title) {
    return /\bApache\b/.test(title);
}

// Whether the URL is a cloneable repository on the ASF GitBox: https://gitbox.apache.org/repos/asf/<name>.git.
// The .git suffix is required, as in the git.kernel.org URLs the Linux CNA publishes.
function isGitboxRepo(repo) {
    let url;
    try {
        url = new URL(String(repo).trim());
    } catch (e) {
        return false;
    }
    return url.protocol === 'https:' &&
        url.hostname === 'gitbox.apache.org' &&
        url.port === '' &&
        url.search === '' &&
        url.hash === '' &&
        /^\/repos\/asf\/[^\/]+\.git$/.test(url.pathname);
}

// Announcement email for one CVE, shared by the "OSS/ASF Emails" tab of the
// editor and the bulk email page. Plain text; the text is sent as written.

// The subject without its "<CVE ID>: " prefix.
function cveEmailSubjectPart(j) {
    var subject = ""
    if (j.containers.cna.title) {
       if (!titleNamesProduct(j.containers.cna.title)) {
          subject = subject + getProductListNoVendor(j) + ": "
       }
       subject = subject + j.containers.cna.title + " "
    } else {
       subject = subject + getProductListNoVendor(j)+": "
       for (var d of j.containers.cna.problemTypes) {
           for (var b of d.descriptions) {
              subject = subject + b.description
           }
       }
    }
    return subject;
}

function cveEmailBody(j, projecturl) {
    var mt = ""
    if (j.containers.cna.metrics) {
        var severity = ""
        var cvss = ""
        for (var m of j.containers.cna.metrics) {
            if (m.other && m.other.content && m.other.content.text) {
                severity = severity + m.other.content.text + " "
            }
            var c = m.cvssV4_0 || m.cvssV3_1 || m.cvssV3_0 || m.cvssV2_0
            if (c && c.vectorString) {
                var score = typeof c.baseScore == "number" ? c.baseScore.toFixed(1) : c.baseScore
                cvss = cvss + "    CVSS " + c.version + ": " + score
                if (c.baseSeverity) cvss = cvss + " (" + c.baseSeverity.toLowerCase() + ")"
                cvss = cvss + " " + c.vectorString + "\n"
            }
        }
        mt = mt + "Severity: " + severity + "\n" + cvss + "\n"
    }
    mt = mt + "Affected versions:\n\n"
    for (var a of j.containers.cna.affected) {
        for (var v of a.versions) {
           mt = mt + "- " + a.product
           if (a.packageName) {
             mt = mt + " (" + a.packageName + ")"
           }
           const openended = v.lessThan == "*" || v.lessThanOrEqual == "*"
           if (v.version == "0" && openended) {
               mt = mt + ": all versions"
           } else {
               if (v.version != "0") mt = mt + " " + v.version
               if (openended) {
                   mt = mt + " or later"
               } else {
                   if (v.lessThan) mt = mt + " before " + v.lessThan
                   if (v.lessThanOrEqual) mt = mt + " through " + v.lessThanOrEqual
               }
           }
           if (v.status != "affected") mt = mt + " " + v.status
           mt = mt + "\n"
        }
    }
    mt = mt + "\nDescription:\n\n"
    for (var d of j.containers.cna.descriptions) {
        mt = mt + d.value.trim() + "\n\n"
    }
    if (j.containers.cna.AKA ) {
        mt = mt + "This issue is also known as "+j.CVE_data_meta.AKA +"\n\n"
    }
    if (j.containers.cna.source.defect && j.containers.cna.source.defect[0]) {
        mt = mt + "This issue is being tracked as "
        for (var d of j.containers.cna.source.defect)
          mt = mt + d + " "
        mt = mt + "\n\n"
    }
    if (j.containers.cna.configurations && j.containers.cna.configurations[0]) {
        mt = mt + "Required Configurations:\n\n"
        for (var d of j.containers.cna.configurations) {
           mt = mt + d.value + "\n\n"
        }
    }        
    if (j.containers.cna.solutions && j.containers.cna.solutions[0] ) {
        mt = mt + "Solution:\n\n"
        for (var d of j.containers.cna.solutions) {
           mt = mt + d.value.trim() + "\n\n"
        }
    }
    if (j.containers.cna.workarounds && j.containers.cna.workarounds[0]) {
        mt = mt + "Work Arounds:\n\n"
        for (var d of j.containers.cna.workarounds) {
           mt = mt + d.value.trim() + "\n\n"
        }
    }
    if (j.containers.cna.credits) {
        mt = mt + "Credit:\n\n"
        for (var d of j.containers.cna.credits) {
           mt = mt + d.value + " ("+d.type+")\n"
        }
        mt = mt + "\n"
    }
    if ((j.containers.cna.references && j.containers.cna.references[0]) || projecturl != "" || 1) {
        mt = mt + "References:\n\n"
        for (var d of j.containers.cna.references) {
           mt = mt + d.url + "\n"
        }
        if (projecturl) {
            mt = mt + projecturl + "\n"
        }
        mt = mt + "https://www.cve.org/CVERecord?id=" + j.cveMetadata.cveId + "\n"
        if (j.containers.cna.source.defect && j.containers.cna.source.defect[0]) {
          for (var d of j.containers.cna.source.defect)
            mt = mt + "https://issues.apache.org/jira/browse/"+ d + "\n"
        }        
        mt = mt + "\n"
    }
    if (j.containers.cna.timeline && j.containers.cna.timeline[0]) {
        mt = mt + "Timeline:\n\n"
        for (var d of j.containers.cna.timeline) {
           mt = mt + d.time.substring(0,10) + ": " + d.value + "\n"
        }
        mt = mt + "\n"
    }
    return mt;
}

// One email for several CVEs of one PMC: one section per CVE, ordered by ID.
// userslists[i] is the comma-separated project list of records[i] ("" if none).
function cveBulkEmail(records, options) {
    var projecturl = options.projecturl || "";
    var entries = records.map(function (j, i) {
        return { j: j, lists: (options.userslists || [])[i] || "" };
    }).sort(function (x, y) {
        return x.j.cveMetadata.cveId < y.j.cveMetadata.cveId ? -1 : (x.j.cveMetadata.cveId > y.j.cveMetadata.cveId ? 1 : 0);
    });
    var lists = [];
    var listSets = [];
    for (var e of entries) {
        var own = e.lists.split(",").map(function (l) { return l.trim(); }).filter(Boolean);
        listSets.push(own.slice().sort().join(","));
        for (var l of own) {
            if (!lists.includes(l)) lists.push(l);
        }
    }
    var replyTo = lists.length ? lists[0] : "";
    var subject, text;
    if (entries.length == 1) {
        var j = entries[0].j;
        subject = j.cveMetadata.cveId + ": " + cveEmailSubjectPart(j);
        text = cveEmailBody(j, projecturl);
    } else {
        var products = [];
        for (var e of entries) {
            for (var p of getProductListNoVendor(e.j).split(", ")) {
                if (p && !products.includes(p)) products.push(p);
            }
        }
        var ids = entries.map(function (e) { return e.j.cveMetadata.cveId; });
        subject = products.join(", ") + ": " + entries.length + " vulnerabilities fixed (" + ids.join(", ") + ")";
        if (subject.length > 200) {
            subject = products.join(", ") + ": " + entries.length + " vulnerabilities fixed";
        }
        var heads = entries.map(function (e) {
            return e.j.cveMetadata.cveId + ": " + cveEmailSubjectPart(e.j).trim();
        });
        text = heads.join("\n") + "\n\n";
        entries.forEach(function (e, i) {
            text = text + "=".repeat(72) + "\n" + heads[i] + "\n\n" + cveEmailBody(e.j, projecturl);
        });
    }
    return {
        subject: subject,
        text: text,
        listsDiffer: listSets.some(function (s) { return s != listSets[0]; }),
        oss: { to: "oss-security@lists.openwall.com", replyTo: replyTo },
        asf: { to: ["announce@apache.org"].concat(lists).join(", "), bcc: "security@apache.org", replyTo: replyTo }
    };
}

// The PMC's project lists and site, used to fill the announcement email.
async function loadProjectUrl(pmc) {
    var url = ""
    try {
	    const abortController = new AbortController()
	    setTimeout(() => abortController.abort(), 5000)
	var response = await fetch('https://whimsy.apache.org/public/committee-info.json', {
	    method: 'GET',
	    credentials: 'omit',
	    headers: {
		'Accept': 'application/json, text/plain, */*'
	    },
	    redirect: 'error',
	    signal: abortController.signal
	});
	if (!response.ok) {
            return url
	} else {
	    var res = await response.json();
	    if (res.committees && res.committees[pmc]) {
                url = res.committees[pmc].site
                return url.replace('http:','https:')
	    }
	}
    } catch (error) {
        return url
    }
    /* If that failed, see if it retired */
    try {
	    const abortController = new AbortController()
	    setTimeout(() => abortController.abort(), 5000)
	var response = await fetch('https://whimsy.apache.org/public/committee-retired.json', {
	    method: 'GET',
	    credentials: 'omit',
	    headers: {
		'Accept': 'application/json, text/plain, */*'
	    },
	    redirect: 'error',
	    signal: abortController.signal
	});
	if (!response.ok) {
            return url
	} else {
	    var res = await response.json();
	    if (res.retired && res.retired[pmc]) {
                url = 'https://attic.apache.org/projects/' + pmc + '.html'
                return url
	    }
	}
    } catch (error) {
        return url
    }
    /* If that failed, try the podlings */
    try {
	    const abortController = new AbortController()
	    setTimeout(() => abortController.abort(), 5000)
	var response = await fetch('https://whimsy.apache.org/public/public_podlings.json', {
	    method: 'GET',
	    credentials: 'omit',
	    headers: {
		'Accept': 'application/json, text/plain, */*'
	    },
	    redirect: 'error',
	    signal: abortController.signal
	});
	if (!response.ok) {
            return url
	} else {
	    var res = await response.json();
	    if (res.podling && res.podling[pmc] && res.podling[pmc].podlingStatus && res.podling[pmc].podlingStatus.website) {
                url = res.podling[pmc].podlingStatus.website
                return url.replace('http:','https:')
	    }
	}
    } catch (error) {
        return url
    }    
}

async function loadEmailLists(pmc) {
    try {
       var response = await fetch('/asfemaillists?pmc='+pmc, { method: 'GET' });
       if (response.ok) {
           return await response.text();
       } else {
           return "";
       }
    } catch (error) {
        return "";
    }
}

// Marks the records as emailed before their announcement is sent; refused
// (409) if any of them already is. Resolves to {ok, status, json}.
async function markEmailed(ids) {
    try {
        var response = await fetch('/markemailed', {
            method: 'POST',
            credentials: 'include',
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json',
                'CSRF-Token': csrfToken
            },
            // An expired session redirects to the login page: that is a failure, not a 200.
            redirect: 'error',
            body: JSON.stringify({ ids: ids })
        });
        var json = {};
        try { json = await response.json(); } catch (e) { }
        return { ok: response.ok, status: response.status, json: json };
    } catch (error) {
        return { ok: false, status: 0, json: { message: error.message } };
    }
}

// Sends a batch's announcement (built by cveBulkEmail) through /sendemails;
// throws when it is not accepted.
async function sendBulkEmails(built) {
    var form = new URLSearchParams();
    form.set('emailtext', built.text);
    form.set('emailsubject', built.subject);
    form.set('emailreplyto', built.asf.replyTo);
    form.set('emailto1', built.oss.to);
    form.set('emailto2', built.asf.to);
    var response = await fetch('/sendemails', {
        method: 'POST',
        credentials: 'include',
        headers: { 'CSRF-Token': csrfToken },
        redirect: 'error',
        body: form
    });
    if (!response.ok) throw new Error(response.statusText || ('HTTP ' + response.status));
}

// The rest of a bulk send once /markemailed has accepted the batch: moves the
// REVIEW records to READY, then sends. Safe to run again (Retry send): a record
// already saved is not saved twice, and nothing is sent until every save worked.
// deps: {records: id -> stored body, status: id -> {review, saved}, saveRecord(body),
// sendEmails(), progress(text)}. Resolves to {ok} or {ok:false, stage, message}.
async function cveBulkFinish(batch, deps) {
    var marked = ' The records are already marked as emailed: use Retry send, or copy the emails above and send them yourself.';
    for (var id of batch) {
        var j = deps.records[id];
        var st = deps.status[id] || {};
        if (!j) {
            return { ok: false, stage: 'save', message: id + ' could not be loaded. No email was sent.' + marked };
        }
        // Only a record still in REVIEW is moved; one changed meanwhile keeps its state.
        if (st.review && !st.saved && j.CNA_private.state == 'REVIEW') {
            deps.progress('Marking ' + id + ' READY...');
            var copy = JSON.parse(JSON.stringify(j));
            copy.CNA_private.state = 'READY';
            try {
                await deps.saveRecord(copy);
            } catch (e) {
                return { ok: false, stage: 'save', message: 'Saving ' + id + ' failed: ' + e.message + '. No email was sent.' + marked };
            }
            st.saved = true;
            st.label = 'marked READY';
        }
    }
    try {
        deps.progress('Sending the emails...');
        await deps.sendEmails();
    } catch (e) {
        return {
            ok: false, stage: 'send',
            message: 'Sending failed: ' + e.message + '. The records are already marked as emailed. ' +
                'The oss-security email may already have gone out: check the list before you use Retry send, ' +
                'or send what is missing yourself from the copies above.'
        };
    }
    return { ok: true };
}

// The per-record "Send these Emails" button: marks the record, saves it (best
// effort: the mark is already stored), then submits the email form.
// deps: {markEmailed(ids), saveRecord(body), submit()}. Resolves to {note, enable}.
async function cveTabSend(j, deps) {
    var r = await deps.markEmailed([j.cveMetadata.cveId]);
    if (r.status == 409) return { note: 'These emails were already sent', enable: false };
    if (!r.ok) return { note: 'Could not send: ' + (r.json.message || r.status), enable: true };
    j.CNA_private.emailed = 'yes';
    var note = '';
    try {
        await deps.saveRecord(j);
    } catch (e) {
        note = 'Marked as emailed and sending, but your other changes were not saved: ' + e.message;
    }
    deps.submit();
    return { note: note, enable: false };
}

if (typeof exports !== 'undefined') {
    exports.sendBulkEmails = sendBulkEmails;
    exports.cveBulkFinish = cveBulkFinish;
    exports.cveTabSend = cveTabSend;
    exports.markEmailed = markEmailed;
    exports.cveEmailSubjectPart = cveEmailSubjectPart;
    exports.cveEmailBody = cveEmailBody;
    exports.cveBulkEmail = cveBulkEmail;
    exports.getProductListNoVendor = getProductListNoVendor;
    exports.isGitboxRepo = isGitboxRepo;
    exports.titleNamesProduct = titleNamesProduct;
    exports.parsePurl = parsePurl;
    exports.purlToLegacyIdentifiers = purlToLegacyIdentifiers;
}
