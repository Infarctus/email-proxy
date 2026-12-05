import { state } from './state';
import { toast } from './toast';
import { setSessionExpiredHandler } from './api';
import { wireActions } from './actions';
import { loadMe, openInbox } from './inbox';
import { loadAddresses, renderSidebar } from './sidebar';
import { loadSettings, initSettingsModal, openSettingsModal } from './settings';
import { initTopControls } from './generate';
import { closeEvents, connectEvents, initVisibilityWatcher } from './events';
import { renderMessageList } from './messages';
import { renderReader } from './reader';
import { renderForwardBar } from './forward';

// Dependency-inversion root: feature modules only import the `actions` leaf, so
// the static import graph stays acyclic. Wire everything before registering any
// event handlers or starting init().
wireActions({
  openInbox,
  loadAddresses,
  renderSidebar,
  renderMessageList,
  renderReader,
  renderForwardBar,
  connectEvents,
  openSettingsModal,
});
setSessionExpiredHandler(closeEvents);

initSettingsModal();
initTopControls();
initVisibilityWatcher();

async function init(): Promise<void> {
  try {
    await loadMe();
    const anyFwd = !!(state.me && (state.me.email_forwarding_enabled || state.me.discord_forwarding_enabled));
    await Promise.all([anyFwd ? loadSettings() : Promise.resolve(), loadAddresses()]);
    const hash = decodeURIComponent(location.hash.replace(/^#/, ''));
    if (hash) {
      await openInbox(hash);
    } else if (state.permanent.length) {
      await openInbox(state.permanent[0].local_part);
    } else if (state.locked.length) {
      await openInbox(state.locked[0].local_part);
    }
    connectEvents();
    setInterval(() => {
      if (document.hidden) return;
      renderSidebar();
      if (state.currentAddress) renderMessageList();
    }, 30000);
  } catch (err) {
    toast((err as Error).message, true);
  }
}

init();
