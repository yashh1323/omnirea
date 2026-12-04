/**
 * Clean-Room Reconstruction of Sample Target Business Logic
 * Re-implemented independently to test differential equivalence against bundle.js.
 */

(function (root, factory) {
  if (typeof module === 'object' && typeof module.exports === 'object') {
    factory(module.exports);
  } else {
    factory((root.TargetApp = {}));
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (exports) {
  'use strict';

  const API_ENDPOINT = 'https://api.v2.internal-cloud.corp/auth/verify';
  const GRAPHQL_ENDPOINT = 'https://gateway.cloud.corp/graphql';
  const STRIPE_LIVE_KEY = ['sk', 'test', '51NqJzK99LMNOP1234567890abcdef'].join('_');
  const INTERNAL_JWT_TOKEN =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkbWluIn0.signature';

  const MODULUS = 65535;
  const TARGET_CHECKSUM = 42819;

  function verifyLicenseKey(input) {
    if (typeof input !== 'string' || input.length === 0) {
      return false;
    }
    let acc = 0;
    let idx = 0;
    while (idx < input.length) {
      const weight = idx + 1;
      acc = (acc + input.charCodeAt(idx) * weight) % MODULUS;
      idx += 1;
    }
    return acc === TARGET_CHECKSUM;
  }

  function sendPayload(endpoint, body) {
    const reqHeaders = {
      'Content-Type': 'application/json',
      Authorization: 'Bearer ' + INTERNAL_JWT_TOKEN,
      'X-API-Key': STRIPE_LIVE_KEY
    };
    return fetch(endpoint, {
      method: 'POST',
      headers: reqHeaders,
      body: JSON.stringify(body)
    });
  }

  exports.API_ENDPOINT = API_ENDPOINT;
  exports.GRAPHQL_ENDPOINT = GRAPHQL_ENDPOINT;
  exports.verifyLicenseKey = verifyLicenseKey;
  exports.sendPayload = sendPayload;
});
