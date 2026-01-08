const ELASTIC_EMAIL_RECORDS = {
  spf: {
    type: 'TXT',
    name: '@',
    value: 'v=spf1 a mx include:_spf.elasticemail.com ~all',
    includeTag: 'include:_spf.elasticemail.com',
    description: 'SPF (Sender Policy Framework) authenticates emails sent from your domain'
  },
  dkim: {
    type: 'TXT',
    name: 'api._domainkey',
    value: 'k=rsa;t=s;p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCbmGbQMzYeMvxwtNQoXN0waGYaciuKx8mtMh5czguT4EZlJXuCt6V+l56mmt3t68FEX5JJ0q4ijG71BGoFRkl87uJi7LrQt1ZZmZCvrEII0YO4mp8sDLXC8g1aUAoi8TJgxq2MJqCaMyj5kAm3Fdy2tzftPCV/lbdiJqmBnWKjtwIDAQAB',
    description: 'DKIM adds a digital signature to verify message authenticity'
  },
  tracking: {
    type: 'CNAME',
    name: 'tracking',
    value: 'api.elasticemail.com',
    description: 'Tracking domain for email analytics (opens, clicks, unsubscribes)'
  },
  dmarc: {
    type: 'TXT',
    name: '_dmarc',
    options: [
      { policy: 'none', value: 'v=DMARC1; p=none;', desc: 'No action, no reports' },
      { policy: 'none-reports', value: 'v=DMARC1; p=none; ruf=mailto:{email}; rua=mailto:{email};', desc: 'No action, receive reports' },
      { policy: 'quarantine', value: 'v=DMARC1; p=quarantine; ruf=mailto:{email}; rua=mailto:{email};', desc: 'Quarantine failed emails, receive reports' },
      { policy: 'reject', value: 'v=DMARC1; p=reject; ruf=mailto:{email}; rua=mailto:{email};', desc: 'Reject failed emails, receive reports' }
    ],
    description: 'DMARC policy tells receivers what to do with unauthenticated emails'
  }
};

let selectedDMARCOption = 0;
let originalDMARCResult = null;

async function checkDNS() {
  const domain = document.getElementById('domainInput').value.trim();
  const subdomainInputs = document.querySelectorAll('.subdomain-input');

  if (!domain) {
    showError('Please enter a domain');
    return;
  }

  hideError();
  showLoading();
  hideResults();

  try {
    const expectedIP = document.getElementById('ipInput').value.trim();

    let subdomains = Array.from(subdomainInputs)
      .map(input => input.value.trim())
      .filter(s => s);

    if (subdomains.length === 0) {
      subdomains = ['@', 'www'];
    } else if (subdomains.includes('@')) {
      const hasWww = subdomains.includes('www');
      if (!hasWww) {
        subdomains.push('www');
      }
    } else if (subdomains.includes('www')) {
      subdomains.unshift('@');
    }

    const aRecordPromises = subdomains.map(subdomain => lookupDNS(domain, 'A', subdomain));
    const aRecordResults = await Promise.all(aRecordPromises);

    const results = {
      a: subdomains.map((subdomain, i) => ({ subdomain, result: aRecordResults[i] })),
      spf: await lookupDNS(domain, 'TXT', '@'),
      dkim: await lookupDNS(domain, 'TXT', 'api._domainkey'),
      tracking: await lookupDNS(domain, 'CNAME', 'tracking'),
      mx: await lookupDNS(domain, 'MX', '@'),
      dmarc: await lookupDNS(domain, 'TXT', '_dmarc')
    };

    displayResults(results, domain, subdomains, expectedIP);
  } catch (error) {
    showError('Error checking DNS records: ' + error.message);
  } finally {
    hideLoading();
  }
}

async function lookupDNS(domain, type, name) {
  const fullName = name === '@' ? domain : `${name}.${domain}`;
  const url = `https://dns.google/resolve?name=${encodeURIComponent(fullName)}&type=${type}`;
  
  const response = await fetch(url);
  const data = await response.json();
  
  if (data.Status !== 0) {
    return { exists: false, records: [], error: true };
  }

  if (!data.Answer) {
    return { exists: false, records: [], error: false };
  }

  const records = data.Answer.map(record => ({
    name: record.name,
    type: record.type,
    data: record.data,
    ttl: record.TTL
  }));

  return { exists: true, records, error: false };
}

function displayResults(results, domain, subdomains, expectedIP) {
  const resultsContainer = document.getElementById('results');
  resultsContainer.innerHTML = '';

  const aResults = results.a.map(({ subdomain, result }) => ({
    ...analyzeARecord(result, domain, subdomain, expectedIP),
    subdomain
  }));

  const spfResult = analyzeSPF(results.spf, domain);
  const dkimResult = analyzeDKIM(results.dkim, domain);
  const trackingResult = analyzeTracking(results.tracking, domain);
  const mxResult = analyzeMX(results.mx, domain);
  const dmarcResult = analyzeDMARC(results.dmarc, domain);

  const recordSections = [];

  aResults.forEach(aResult => {
    recordSections.push({
      html: createARecordSection(aResult, domain, aResult.subdomain),
      status: aResult.status
    });
  });

  recordSections.push({
    html: createRecordSection('SPF', spfResult, ELASTIC_EMAIL_RECORDS.spf),
    status: spfResult.status
  });

  recordSections.push({
    html: createRecordSection('DKIM', dkimResult, ELASTIC_EMAIL_RECORDS.dkim),
    status: dkimResult.status
  });

  recordSections.push({
    html: createRecordSection('Tracking', trackingResult, ELASTIC_EMAIL_RECORDS.tracking),
    status: trackingResult.status
  });

  recordSections.push({
    html: createMXSection(mxResult),
    status: mxResult.hasMX ? 'correct' : 'missing'
  });

  originalDMARCResult = dmarcResult;

  recordSections.push({
    html: createDMARCSection(dmarcResult, domain),
    status: dmarcResult.status
  });

  const statusPriority = {
    'missing': 0,
    'update': 1,
    'correct': 2
  };

  recordSections.sort((a, b) => statusPriority[a.status] - statusPriority[b.status]);

  recordSections.forEach(section => {
    resultsContainer.innerHTML += section.html;
  });

  resultsContainer.classList.add('active');
  updateOverallStatus(aResults, spfResult, dkimResult, trackingResult, dmarcResult);
}

function analyzeSPF(result, domain) {
  let spfRecords = result.records.filter(r => {
    const data = r.data.trim();
    return data.toLowerCase().startsWith('v=spf1') || data.startsWith('"v=spf1');
  });

  if (spfRecords.length === 0) {
    return {
      status: 'missing',
      current: null,
      required: getRequiredRecord('spf', domain),
      message: 'No SPF record found. You need to create one.'
    };
  }

  const elasticEmailInclude = 'include:_spf.elasticemail.com';

  let hasElasticEmail = false;
  let allRecords = spfRecords.map(r => {
    const cleaned = r.data.replace(/^"|"$/g, '').trim();
    if (cleaned.toLowerCase().includes(elasticEmailInclude)) {
      hasElasticEmail = true;
    }
    return r.data;
  });

  if (hasElasticEmail) {
    let message = 'SPF record is correctly configured.';
    if (spfRecords.length > 1) {
      message = '⚠️ WARNING: Multiple SPF records detected. You should consolidate into one SPF record, but Elastic Email is included in at least one.';
    }
    return {
      status: 'correct',
      current: allRecords.join(' | '),
      required: null,
      message: message
    };
  }

  return {
    status: 'update',
    current: allRecords.join(' | '),
    required: getRequiredRecord('spf', domain),
    message: spfRecords.length > 1 ? 'Multiple SPF records found, none include Elastic Email.' : 'SPF record exists but needs Elastic Email include added.'
  };
}

function analyzeDKIM(result, domain) {
  const dkimRecords = result.records.filter(r => r.data.toLowerCase().includes('k=rsa'));

  if (dkimRecords.length === 0) {
    return {
      status: 'missing',
      current: null,
      required: getRequiredRecord('dkim', domain),
      message: 'No DKIM record found. You need to create one.'
    };
  }

  const dkimRecord = dkimRecords[0].data.replace(/"/g, '').trim();
  const expectedPublicKey = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCbmGbQMzYeMvxwtNQoXN0waGYaciuKx8mtMh5czguT4EZlJXuCt6V+l56mmt3t68FEX5JJ0q4ijG71BGoFRkl87uJi7LrQt1ZZmZCvrEII0YO4mp8sDLXC8g1aUAoi8TJgxq2MJqCaMyj5kAm3Fdy2tzftPCV/lbdiJqmBnWKjtwIDAQAB';

  if (dkimRecord.includes(expectedPublicKey)) {
    return {
      status: 'correct',
      current: dkimRecords[0].data,
      required: null,
      message: 'DKIM record is correctly configured.'
    };
  }

  return {
    status: 'update',
    current: dkimRecords[0].data,
    required: getRequiredRecord('dkim', domain),
    message: 'DKIM record exists but has incorrect value.'
  };
}

function analyzeTracking(result, domain) {
  if (!result.exists) {
    return {
      status: 'missing',
      current: null,
      required: getRequiredRecord('tracking', domain),
      message: 'No tracking record found. You need to create one.'
    };
  }

  const trackingRecord = result.records[0].data.replace(/\.$/, '');
  if (trackingRecord.toLowerCase() === 'api.elasticemail.com') {
    return {
      status: 'correct',
      current: trackingRecord,
      required: null,
      message: 'Tracking CNAME is correctly configured.'
    };
  }

  return {
    status: 'update',
    current: trackingRecord,
    required: getRequiredRecord('tracking', domain),
    message: 'Tracking CNAME exists but points to wrong destination.'
  };
}

function analyzeMX(result, domain) {
  if (!result.exists) {
    return {
      hasMX: false,
      records: [],
      message: 'No MX records found. You may need to configure a mail server.'
    };
  }

  return {
    hasMX: true,
    records: result.records,
    message: 'MX records found. If you have a mail provider (Gmail, Outlook, etc.), these are likely correct.'
  };
}

function analyzeARecord(result, domain, subdomain, expectedIP) {
  if (!result.exists) {
    return {
      status: 'missing',
      current: null,
      expected: expectedIP,
      message: 'No A record found. You need to create one.'
    };
  }

  const currentIP = result.records[0].data;
  
  if (!expectedIP) {
    return {
      status: 'correct',
      current: currentIP,
      expected: null,
      message: 'A record found: ' + currentIP
    };
  }

  if (currentIP === expectedIP) {
    return {
      status: 'correct',
      current: currentIP,
      expected: expectedIP,
      message: 'A record is correctly configured.'
    };
  }

  return {
    status: 'update',
    current: currentIP,
    expected: expectedIP,
    message: 'A record exists but points to a different IP address.'
  };
}

function analyzeDMARC(result, domain) {
  const dmarcRecords = result.records.filter(r => r.data.toLowerCase().startsWith('v=dmarc1'));

  if (dmarcRecords.length === 0) {
    return {
      status: 'missing',
      current: null,
      required: getRequiredRecord('dmarc', domain),
      message: 'No DMARC record found. You should create one for better email deliverability.'
    };
  }

  return {
    status: 'correct',
    current: dmarcRecords[0].data,
    required: null,
    message: 'DMARC record exists. Review if it meets your requirements.'
  };
}

function getRequiredRecord(recordType, domain) {
  const record = ELASTIC_EMAIL_RECORDS[recordType];

  if (recordType === 'spf') {
    return {
      type: record.type,
      name: '@',
      value: record.value,
      note: 'If you have an existing SPF record, just add: ' + record.includeTag
    };
  }

  if (recordType === 'dkim') {
    return {
      type: record.type,
      name: 'api._domainkey',
      value: record.value
    };
  }

  if (recordType === 'tracking') {
    return {
      type: record.type,
      name: 'tracking',
      value: record.value + '.'
    };
  }

  if (recordType === 'dmarc') {
    return {
      type: record.type,
      name: '_dmarc',
      value: record.options[0].value
    };
  }
}

function createRecordSection(title, result, config) {
  const statusClass = `status-${result.status}`;
  const statusText = result.status.charAt(0).toUpperCase() + result.status.slice(1);

  const hasData = result.current || result.required;
  const needsAmending = result.status !== 'correct';
  
  let expectedValue = result.required ? result.required.value : null;
  let expectedValueRaw = result.required ? result.required.value : null;
  
  if (title === 'SPF' && result.status === 'update' && result.current) {
    const cleanedCurrent = result.current.replace(/^"|"$/g, '').trim();
    const elasticInclude = '<strong>include:_spf.elasticemail.com</strong>';
    const elasticIncludeRaw = 'include:_spf.elasticemail.com';
    
    if (cleanedCurrent.includes('~all')) {
      expectedValue = cleanedCurrent.replace('~all', `${elasticInclude} ~all`);
      expectedValueRaw = cleanedCurrent.replace('~all', `${elasticIncludeRaw} ~all`);
    } else if (cleanedCurrent.includes('-all')) {
      expectedValue = cleanedCurrent.replace('-all', `${elasticInclude} -all`);
      expectedValueRaw = cleanedCurrent.replace('-all', `${elasticIncludeRaw} -all`);
    } else {
      expectedValue = `${cleanedCurrent} ${elasticInclude}`;
      expectedValueRaw = `${cleanedCurrent} ${elasticIncludeRaw}`;
    }
  }

  return `
    <div class="record-section ${needsAmending ? statusClass : ''}">
      <div class="record-header">
        <span class="record-title">${title}</span>
        <span class="status-badge ${statusClass}">${statusText}</span>
      </div>
      <div class="record-info">
        <strong>Description:</strong> ${config.description}
      </div>
      <div class="record-info">
        <strong>Status:</strong> ${result.message}
      </div>
      ${hasData ? `
        <div class="record-info">
          <strong>DNS Record Details:</strong>
          <table class="record-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Name/Host</th>
                <th>Current Value</th>
                ${expectedValue ? '<th>Expected Value</th>' : ''}
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>${config.type}</td>
                <td>${config.name}</td>
                <td class="${result.status === 'correct' ? 'current-value correct' : 'current-value'}">${result.current || '<em style="color: #888;">None</em>'}</td>
                ${expectedValue ? `<td class="required-value">${expectedValue} <button class="copy-btn" onclick="copyToClipboard('${expectedValueRaw.replace(/'/g, "\\'").replace(/"/g, '&quot;')}')" style="margin-left: 10px;">Copy</button></td>` : ''}
              </tr>
            </tbody>
          </table>
          ${result.required && result.required.note && title !== 'SPF' ? `<p style="margin-top: 10px; font-style: italic; color: #fbbf24;">${result.required.note}</p>` : ''}
        </div>
      ` : ''}
    </div>
  `;
}

function createMXSection(result) {
  const statusClass = result.hasMX ? 'status-correct' : 'status-missing';
  const statusText = result.hasMX ? 'Configured' : 'Missing';
  
  let tableHTML = '';
  if (result.hasMX) {
    tableHTML = `
      <table class="record-table">
        <thead>
          <tr>
            <th>Priority</th>
            <th>Mail Server</th>
          </tr>
        </thead>
        <tbody>
          ${result.records.map(r => {
            const parts = r.data.split(' ');
            return `<tr><td>${parts[0]}</td><td>${parts.slice(1).join(' ')}</td></tr>`;
          }).join('')}
        </tbody>
      </table>
    `;
  }

  return `
    <div class="record-section ${!result.hasMX ? statusClass : ''}">
      <div class="record-header">
        <span class="record-title">MX Records</span>
        <span class="status-badge ${statusClass}">${statusText}</span>
      </div>
      <div class="record-info">
        <strong>Description:</strong> MX records specify which mail servers receive email for your domain
      </div>
      <div class="record-info">
        <strong>Status:</strong> ${result.message}
      </div>
      ${tableHTML}
    </div>
  `;
}

function createARecordSection(result, domain, subdomain) {
  const statusClass = `status-${result.status}`;
  const statusText = result.status.charAt(0).toUpperCase() + result.status.slice(1);
  const recordName = subdomain;
  const displaySubdomain = subdomain === '@' ? 'Base Domain (@)' : subdomain;
  
  let tableHTML = '';
  if (result.current || result.expected) {
    tableHTML += `
      <div class="record-info">
        <strong>DNS Record Comparison:</strong>
        <table class="record-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Name/Host</th>
              <th>Current Value</th>
              ${result.expected ? '<th>Expected Value</th>' : ''}
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>A</td>
              <td>${recordName}</td>
              <td class="${result.current && result.expected && result.current === result.expected ? 'current-value correct' : (result.expected ? 'current-value' : '')}">${result.current || '<em style="color: #888;">None</em>'}</td>
              ${result.expected ? `<td class="required-value">${result.expected}</td>` : ''}
            </tr>
          </tbody>
        </table>
      </div>
    `;
  }

  return `
    <div class="record-section ${result.status !== 'correct' ? statusClass : ''}">
      <div class="record-header">
        <span class="record-title">A Record (${displaySubdomain})</span>
        <span class="status-badge ${statusClass}">${statusText}</span>
      </div>
      <div class="record-info">
        <strong>Description:</strong> A record maps your domain to an IP address
      </div>
      <div class="record-info">
        <strong>Status:</strong> ${result.message}
      </div>
      ${tableHTML}
    </div>
  `;
}

function createDMARCSection(result, domain) {
  const statusClass = result.status === 'missing' ? 'status-update' : 'status-correct';
  const statusText = result.status === 'missing' ? 'Recommended' : 'Exists';

  let optionsHTML = ELASTIC_EMAIL_RECORDS.dmarc.options.map((opt, i) => `
    <div class="dmarc-option ${i === selectedDMARCOption ? 'selected' : ''}" onclick="selectDMARCOption(${i})">
      <h4>Option ${i + 1}: ${opt.policy}</h4>
      <p>${opt.desc}</p>
    </div>
  `).join('');

  let currentValue = result.current || null;
  let expectedValue = null;
  let expectedValueRaw = null;

  let extractedEmail = 'YOUR_EMAIL@' + domain;
  
  if (currentValue) {
    const ruaMatch = currentValue.match(/rua=mailto:([^;\s]+)/);
    const rufMatch = currentValue.match(/ruf=mailto:([^;\s]+)/);
    
    if (ruaMatch && ruaMatch[1]) {
      extractedEmail = ruaMatch[1];
    } else if (rufMatch && rufMatch[1]) {
      extractedEmail = rufMatch[1];
    }
  }

  let emailInputHTML = selectedDMARCOption >= 1 ? `
    <div class="email-input active">
      <input type="text" id="dmarcEmail" placeholder="Enter your email for reports (e.g., admin@${domain})" value="${extractedEmail.startsWith('YOUR_EMAIL') ? '' : extractedEmail}" style="width: 100%; margin-top: 10px;">
    </div>
  ` : '';

  const selectedOption = ELASTIC_EMAIL_RECORDS.dmarc.options[selectedDMARCOption];
  
  if (selectedOption.value.includes('{email}')) {
    expectedValue = selectedOption.value.replace(/{email}/g, extractedEmail);
  } else {
    expectedValue = selectedOption.value;
  }
  expectedValueRaw = expectedValue;

  const hasData = currentValue || expectedValue;

  return `
    <div class="record-section ${result.status !== 'correct' ? statusClass : ''}">
      <div class="record-header">
        <span class="record-title">DMARC</span>
        <span class="status-badge ${statusClass}">${statusText}</span>
      </div>
      <div class="record-info">
        <strong>Description:</strong> ${ELASTIC_EMAIL_RECORDS.dmarc.description}
      </div>
      <div class="record-info">
        <strong>Status:</strong> ${result.message}
      </div>
      <div class="dmarc-options">
        ${optionsHTML}
      </div>
      ${emailInputHTML}
      ${hasData ? `
        <div class="record-info">
          <strong>DNS Record Details:</strong>
          <table class="record-table">
            <thead>
              <tr>
                <th>Type</th>
                <th>Name/Host</th>
                <th>Current Value</th>
                ${expectedValue ? '<th>Expected Value</th>' : ''}
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>TXT</td>
                <td>_dmarc</td>
                <td class="${result.status === 'correct' ? 'current-value correct' : 'current-value'}">${currentValue || '<em style="color: #888;">None</em>'}</td>
                ${expectedValue ? `<td class="required-value">${expectedValue} <button class="copy-btn" onclick="copyToClipboard('${expectedValueRaw.replace(/'/g, "\\'").replace(/"/g, '&quot;')}')" style="margin-left: 10px;">Copy</button></td>` : ''}
              </tr>
            </tbody>
          </table>
        </div>
      ` : ''}
    </div>
  `;
}

function selectDMARCOption(index) {
  selectedDMARCOption = index;
  const results = document.getElementById('results');
  const domain = document.getElementById('domainInput').value.trim();

  const tempDiv = document.createElement('div');
  tempDiv.innerHTML = createDMARCSection(originalDMARCResult, domain);

  const recordSections = results.querySelectorAll('.record-section');
  for (const section of recordSections) {
    const title = section.querySelector('.record-title');
    if (title && title.textContent === 'DMARC') {
      section.outerHTML = tempDiv.innerHTML;
      break;
    }
  }
}

function showLoading() {
  document.getElementById('loading').style.display = 'block';
  document.getElementById('checkBtn').disabled = true;
}

function hideLoading() {
  document.getElementById('loading').style.display = 'none';
  document.getElementById('checkBtn').disabled = false;
}

function showResults() {
  document.getElementById('results').classList.add('active');
}

function hideResults() {
  document.getElementById('results').classList.remove('active');
}

function showError(message) {
  const errorEl = document.getElementById('error');
  errorEl.textContent = message;
  errorEl.style.display = 'block';
}

function hideError() {
  document.getElementById('error').style.display = 'none';
}

function updateOverallStatus(aResults, spfResult, dkimResult, trackingResult, dmarcResult) {
  const overallStatus = document.getElementById('overallStatus');
  const statusSummary = document.getElementById('statusSummary');
  const title = document.getElementById('overallStatusTitle');

  const results = {};
  aResults.forEach(aResult => {
    results[`A Record (${aResult.subdomain})`] = aResult.status;
  });
  results['SPF'] = spfResult.status;
  results['DKIM'] = dkimResult.status;
  results['Tracking'] = trackingResult.status;
  results['DMARC'] = dmarcResult.status;

  let correct = 0, update = 0, missing = 0;

  for (const [key, value] of Object.entries(results)) {
    if (value === 'correct') correct++;
    else if (value === 'update') update++;
    else if (value === 'missing') missing++;
  }

  let summaryHTML = '';
  if (correct > 0) {
    summaryHTML += `<div class="stat correct">✓ ${correct} Correct</div>`;
  }
  if (update > 0) {
    summaryHTML += `<div class="stat update">⚠ ${update} Needs Update</div>`;
  }
  if (missing > 0) {
    summaryHTML += `<div class="stat missing">✗ ${missing} Missing</div>`;
  }

  statusSummary.innerHTML = summaryHTML;

  if (update === 0 && missing === 0) {
    overallStatus.className = 'overall-status show success';
    title.textContent = '🎉 All DNS records are correctly configured!';
  } else if (missing === 0) {
    overallStatus.className = 'overall-status show warning';
    title.textContent = '⚠️ Some DNS records need to be updated';
  } else {
    overallStatus.className = 'overall-status show error';
    title.textContent = '❌ Some DNS records are missing or incorrect';
  }
}

function toggleInputSection() {
  const inputSection = document.getElementById('inputSection');
  const toggleBtn = document.getElementById('toggleInputs');
  
  inputSection.classList.toggle('collapsed');
  
  if (inputSection.classList.contains('collapsed')) {
    toggleBtn.textContent = 'Edit Configuration';
    updateDisplayFields();
  } else {
    toggleBtn.textContent = 'Hide Configuration';
  }
}

function updateDisplayFields() {
  const domain = document.getElementById('domainInput').value.trim();
  const subdomainInputs = document.querySelectorAll('.subdomain-input');
  const subdomains = Array.from(subdomainInputs)
    .map(input => input.value.trim())
    .filter(s => s);
  const ip = document.getElementById('ipInput').value.trim();

  let displayHTML = '';
  if (subdomains.length > 0) {
    displayHTML += `Subdomains: <strong>${subdomains.join(', ')}</strong> | `;
  }
  displayHTML += `Domain: <strong>${domain}</strong>`;
  if (ip) {
    displayHTML += ` | Expected IP: <strong>${ip}</strong>`;
  }

  document.getElementById('displaySubdomain').innerHTML = displayHTML;
}

function loadURLParameters() {
  const urlParams = new URLSearchParams(window.location.search);
  const domain = urlParams.get('domain');
  const subdomain = urlParams.get('subdomain');
  const ip = urlParams.get('ip');

  if (domain) {
    document.getElementById('domainInput').value = domain;
  }
  if (subdomain) {
    const subdomains = subdomain.split(',').map(s => s.trim()).filter(s => s);
    const container = document.getElementById('subdomainInputs');
    container.innerHTML = '';
    subdomains.forEach(s => {
      const newRow = document.createElement('div');
      newRow.className = 'subdomain-row';
      newRow.innerHTML = `
        <input type="text" class="subdomain-input" placeholder="Subdomain (e.g., www)" value="${s}">
        <button class="remove-btn" onclick="removeSubdomain(this)">×</button>
      `;
      container.appendChild(newRow);
    });
  }
  if (ip) {
    document.getElementById('ipInput').value = ip;
  }

  if (domain) {
    document.getElementById('inputSection').classList.add('collapsed');
    document.getElementById('toggleInputs').textContent = 'Edit Configuration';
    updateDisplayFields();
    checkDNS();
  }
}

function addSubdomain() {
  const container = document.getElementById('subdomainInputs');
  const newRow = document.createElement('div');
  newRow.className = 'subdomain-row';
  newRow.innerHTML = `
    <input type="text" class="subdomain-input" placeholder="Subdomain (e.g., api)">
    <button class="remove-btn" onclick="removeSubdomain(this)">×</button>
  `;
  container.appendChild(newRow);
  updateURL();
}

function removeSubdomain(button) {
  const container = document.getElementById('subdomainInputs');
  if (container.children.length > 1) {
    button.parentElement.remove();
    updateURL();
  }
}

function updateURL() {
  const domain = document.getElementById('domainInput').value.trim();
  const subdomainInputs = document.querySelectorAll('.subdomain-input');
  const subdomains = Array.from(subdomainInputs)
    .map(input => input.value.trim())
    .filter(s => s)
    .join(',');
  const ip = document.getElementById('ipInput').value.trim();

  const url = new URL(window.location);

  if (domain) {
    url.searchParams.set('domain', domain);
  } else {
    url.searchParams.delete('domain');
  }

  if (subdomains) {
    url.searchParams.set('subdomain', subdomains);
  } else {
    url.searchParams.delete('subdomain');
  }

  if (ip) {
    url.searchParams.set('ip', ip);
  } else {
    url.searchParams.delete('ip');
  }

  window.history.replaceState({}, '', url);
}

document.getElementById('domainInput').addEventListener('keypress', function(e) {
  if (e.key === 'Enter') {
    checkDNS();
  }
});

document.getElementById('domainInput').addEventListener('input', updateURL);
document.getElementById('subdomainInputs').addEventListener('input', function(e) {
  if (e.target.classList.contains('subdomain-input')) {
    updateURL();
  }
});
document.getElementById('ipInput').addEventListener('input', updateURL);

document.addEventListener('DOMContentLoaded', loadURLParameters);

function copyToClipboard(text) {
  const tempTextArea = document.createElement('textarea');
  tempTextArea.value = text;
  document.body.appendChild(tempTextArea);
  tempTextArea.select();
  document.execCommand('copy');
  document.body.removeChild(tempTextArea);
}
