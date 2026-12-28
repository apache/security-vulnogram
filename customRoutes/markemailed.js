// Marks records as emailed before their announcement email is sent, so that
// an announcement goes out once even when two pages send it at the same time.
const express = require('express');
const protected = express.Router();
const csurf = require('csurf');
const asf = require('../custom/asf.js');

var csrfProtection = csurf();

const ID = 'body.cveMetadata.cveId';
const FLAG = 'body.CNA_private.emailed';
const ID_RE = /^CVE-\d{4}-\d{4,}$/;

// Claims every record in ids, or none of them.
// Returns {status, json}: 200 {marked}, 400 {message} or 409 {results: [{id, reason}]}.
async function markEmailed(Document, ids, user) {
    if (!Array.isArray(ids)) {
        return { status: 400, json: { message: 'ids must be a list of record IDs' } };
    }
    var wanted = [];
    for (var id of ids) {
        if (id === '') continue;
        if (typeof id !== 'string' || !ID_RE.test(id)) {
            return { status: 400, json: { message: 'Not a record ID: ' + JSON.stringify(id) } };
        }
        if (!wanted.includes(id)) wanted.push(id);
    }
    if (wanted.length == 0) {
        return { status: 400, json: { message: 'No records given' } };
    }

    var problems = [];
    for (var id of wanted) {
        var doc = await Document.findOne({ [ID]: id });
        if (!doc) {
            problems.push({ id: id, reason: 'not found' });
        } else if (!asf.asfdocacl('cve5', doc, user.pmcs)) {
            problems.push({ id: id, reason: 'not yours' });
        } else if (doc.body.CNA_private && doc.body.CNA_private.emailed === 'yes') {
            problems.push({ id: id, reason: 'already emailed' });
        }
    }
    if (problems.length) {
        return { status: 409, json: { results: problems } };
    }

    // Claim each one atomically; if another page got there first, give back
    // the ones claimed here.
    var claimed = [];
    for (var id of wanted) {
        var got = await Document.findOneAndUpdate(
            { [ID]: id, [FLAG]: { $ne: 'yes' } },
            { $set: { [FLAG]: 'yes' } });
        if (!got) {
            for (var c of claimed) {
                await Document.findOneAndUpdate({ [ID]: c }, { $unset: { [FLAG]: '' } });
            }
            return { status: 409, json: { results: [{ id: id, reason: 'already emailed' }] } };
        }
        claimed.push(id);
    }
    console.log('markemailed ' + claimed.join(',') + ' by ' + user.username);
    return { status: 200, json: { marked: claimed } };
}

protected.post('/', csrfProtection, async function (req, res) {
    var r = await markEmailed(res.locals.docs.cve5.Document, req.body && req.body.ids, req.user);
    res.status(r.status).json(r.json);
});

module.exports = {
    protected: protected,
    markEmailed: markEmailed
};
