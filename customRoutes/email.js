const fs = require("fs");
const nodemailer = require("nodemailer");
const conf = require('../config/conf');

// set from: (default security@) to: subject: text 

function dkimOptions() {
    if (!conf.dkim || !conf.dkim.domainName || !conf.dkim.keySelector || !conf.dkim.privateKey) {
        return undefined;
    }
    try {
        return {
            domainName: conf.dkim.domainName,
            keySelector: conf.dkim.keySelector,
            privateKey: fs.readFileSync(conf.dkim.privateKey, 'utf8')
        };
    } catch (e) {
        console.error('DKIM private key could not be read: ' + e.message);
        return undefined;
    }
}

module.exports = {
    dkimOptions: dkimOptions,
    sendemail: async function (mailinfo)  {
	let transporter = nodemailer.createTransport({
	    sendmail: true,
	    newline: 'unix',
	    path: '/usr/sbin/sendmail',
	});
	if (!mailinfo.from) {
	    mailinfo.from = "cveprocess site <security@apache.org>";
	}
	if (!mailinfo.to) {
	    mailinfo.to = "ASF Security <security@apache.org>";
	}	
	var dkim = dkimOptions();
	if (dkim) {
	    mailinfo.dkim = dkim;
	}
	if (conf.cveapiliveservice) {
		let info = await transporter.sendMail(mailinfo);
		return info.messageId;
	} else {
		console.log(mailinfo.text)
		return "(not live, no message id)"
	}
    }
}
