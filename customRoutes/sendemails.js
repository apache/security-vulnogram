const express = require('express');
const protected = express.Router();
const conf = require('../config/conf');
const csurf = require('csurf');
var request = require('request');
const email = require('./email.js');
//const doc = require('../routes/doc.js');
//const optSet = require('../models/set');

var csrfProtection = csurf();

// When the deployment reserves announcements for the security team, a PMC
// member cannot send them even if the form is submitted directly.
function canSendEmails(user) {
    return !conf.securityteamemails ||
        !!(user && Array.isArray(user.pmcs) && user.pmcs.includes(conf.admingroupname));
}

protected.post('/', csrfProtection, async function(req,res) {
    if (!canSendEmails(req.user)) {
        res.status(403);
        return res.send('Only the security team can send these emails.');
    }
    var to1 = req.body.emailto1;
    var to2 = req.body.emailto2;
    if (conf.cveapiliveservice) {
        var se1 = await email.sendemail({"from":"\""+req.user.name+"\" <"+req.user.email+">","to":to1,"replyTo":req.body.emailreplyto,"subject":req.body.emailsubject,"text":req.body.emailtext}).then( (x) => {  console.log("sent OSS notification mail "+x);});
        var se2 = await email.sendemail({"from":"\""+req.user.name+"\" <"+req.user.email+">","to":to2,"bcc":"security@apache.org","replyTo":req.body.emailreplyto,"subject":req.body.emailsubject,"text":req.body.emailtext}).then( (x) => {  console.log("sent ASF notification mail "+x);});    
    } else {
        console.log("Not actually sending OSS/ASF emails in dev mode")
    }
    req.flash('success', conf.cveapiliveservice
        ? 'Sent the emails!'
        : 'Dev mode: emails NOT sent (logged to console).');
    res.render('blank');
});

module.exports = {
    protected: protected,
    canSendEmails: canSendEmails
};
