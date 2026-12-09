const express = require('express');
const protected = express.Router();
const conf = require('../config/conf');
const csurf = require('csurf');
var request = require('request');
const email = require('./email.js');
const cve5Script = require('../custom/cve5/script.js');
//const doc = require('../routes/doc.js');
//const optSet = require('../models/set');

var csrfProtection = csurf();

protected.post('/', csrfProtection, async function(req,res) {
    var to1 = req.body.emailto1;
    var to2 = req.body.emailto2;
    var thread = '';
    if (conf.cveapiliveservice) {
        var se1 = await email.sendemail({"from":"\""+req.user.name+"\" <"+req.user.email+">","to":to1,"replyTo":req.body.emailreplyto,"subject":req.body.emailsubject,"text":req.body.emailtext});
        console.log("sent OSS notification mail "+se1);
        var se2 = await email.sendemail({"from":"\""+req.user.name+"\" <"+req.user.email+">","to":to2,"bcc":"security@apache.org","replyTo":req.body.emailreplyto,"subject":req.body.emailsubject,"text":req.body.emailtext});
        console.log("sent ASF notification mail "+se2);
        thread = cve5Script.vendorAdvisoryThreadUrl(se2);
    } else {
        console.log("Not actually sending OSS/ASF emails in dev mode")
    }
    if (req.accepts(['json', 'html']) === 'json') {
        return res.json({
            sent: !!conf.cveapiliveservice,
            thread: thread
        });
    }
    req.flash('success', conf.cveapiliveservice
        ? 'Sent the emails!'
        : 'Dev mode: emails NOT sent (logged to console).');
    res.render('blank');
});

module.exports = {
    protected: protected
};
