// The bulk email page: one announcement email for several records of one
// PMC. The page builds the email in the browser and sends it through
// /markemailed and /sendemails; this route only checks the selection.
const express = require('express');
const fs = require('fs');
const path = require('path');
const protected = express.Router();
const csurf = require('csurf');
const asf = require('../custom/asf.js');

var csrfProtection = csurf();

const ID_RE = /^CVE-\d{4}-\d{4,}$/;
// The email builder and the list loaders, shared with the editor's email tab.
const sharedScript = fs.readFileSync(path.join(__dirname, '../custom/cve5/script.js'), 'utf8');

// Resolves to {ok: true, pmc, ids} or {ok: false, message}.
async function checkSelection(Document, ids, user) {
    var wanted = [];
    for (var id of ids) {
        if (id === '') continue;
        if (!ID_RE.test(id)) {
            return { ok: false, message: 'Not a record ID: ' + id };
        }
        if (!wanted.includes(id)) wanted.push(id);
    }
    if (wanted.length == 0) {
        return { ok: false, message: 'Select one or more records on the list first.' };
    }
    var owners = {};
    for (var id of wanted) {
        var doc = await Document.findOne({ 'body.cveMetadata.cveId': id });
        if (!doc) {
            return { ok: false, message: id + ' was not found.' };
        }
        if (!asf.asfdocacl('cve5', doc, user.pmcs)) {
            return { ok: false, message: id + ' does not belong to one of your PMCs.' };
        }
        var owner = doc.body.CNA_private && doc.body.CNA_private.owner;
        (owners[owner] = owners[owner] || []).push(id);
    }
    var pmcs = Object.keys(owners);
    if (pmcs.length > 1) {
        return { ok: false, message: 'One email covers the records of one PMC. The selection mixes ' +
            pmcs.map(function (p) { return p + ' (' + owners[p].join(', ') + ')'; }).join(' and ') + '.' };
    }
    return { ok: true, pmc: pmcs[0], ids: wanted };
}

// JSON that is safe to write into an inline <script>.
function scriptJSON(value) {
    return JSON.stringify(value).replace(/</g, '\\u003c')
        .replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
}

protected.get('/', csrfProtection, async function (req, res) {
    var ids = String(req.query.ids || '').split(',').map(function (s) { return s.trim(); });
    var r = await checkSelection(res.locals.docs.cve5.Document, ids, req.user);
    res.render('../customRoutes/bulkemail', {
        title: 'Bulk announcement email',
        message: r.ok ? '' : r.message,
        pmc: r.ok ? r.pmc : '',
        pageData: scriptJSON({ ids: r.ok ? r.ids : [], pmc: r.ok ? r.pmc : '' }),
        sharedScript: sharedScript,
        csrfToken: req.csrfToken()
    });
});

module.exports = {
    protected: protected,
    checkSelection: checkSelection,
    scriptJSON: scriptJSON
};
