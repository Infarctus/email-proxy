import { test } from 'node:test';
import assert from 'node:assert/strict';
import { passwordForPath } from '../src/api';
import { state } from '../src/state';
import type { Me } from '../src/types';

function me(authMode: string): Me {
  return { auth_mode: authMode } as Me;
}

test('passwordForPath is inert outside AUTH_MODE=none', () => {
  state.me = me('basic');
  state.addrPasswords = new Map([['alice', 'secret']]);
  assert.deepEqual(passwordForPath('/api/addresses/alice'), {});
});

test('passwordForPath adds the header for a protected address', () => {
  state.me = me('none');
  state.addrPasswords = new Map([['alice', 'secret']]);
  assert.deepEqual(passwordForPath('/api/addresses/alice'), { 'X-Inbox-Password': 'secret' });
  assert.deepEqual(passwordForPath('/api/addresses/alice/lock'), { 'X-Inbox-Password': 'secret' });
  assert.deepEqual(passwordForPath('/api/addresses/alice?x=1'), { 'X-Inbox-Password': 'secret' });
  assert.deepEqual(passwordForPath('/api/addresses/alice/messages/1'), { 'X-Inbox-Password': 'secret' });
});

test('passwordForPath skips generate and unknown addresses', () => {
  state.me = me('none');
  state.addrPasswords = new Map([
    ['generate', 'nope'],
    ['bob', 'bob-pw'],
  ]);
  assert.deepEqual(passwordForPath('/api/addresses/generate'), {});
  assert.deepEqual(passwordForPath('/api/addresses/alice'), {});
});

test('passwordForPath decodes URL-encoded local parts', () => {
  state.me = me('none');
  state.addrPasswords = new Map([['a b', 'space-pw']]);
  assert.deepEqual(passwordForPath('/api/addresses/a%20b'), { 'X-Inbox-Password': 'space-pw' });
});

test('passwordForPath uses the open inbox for message paths', () => {
  state.me = me('none');
  state.currentLocalPart = 'carol';
  state.addrPasswords = new Map([['carol', 'carol-pw']]);
  assert.deepEqual(passwordForPath('/api/messages/abc/read'), { 'X-Inbox-Password': 'carol-pw' });

  state.currentLocalPart = null;
  assert.deepEqual(passwordForPath('/api/messages/abc/read'), {});
});
