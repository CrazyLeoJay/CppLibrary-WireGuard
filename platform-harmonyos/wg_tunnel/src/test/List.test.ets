import singleFlightLoopTest from './SingleFlightLoop.test';
import vpnRunStatusTextTest from './VpnRunStatusText.test';
import vpnEventFreshnessTest from './VpnEventFreshness.test';
import appFilterModeTest from './AppFilterMode.test';

export default function testsuite() {
  singleFlightLoopTest();
  vpnRunStatusTextTest();
  vpnEventFreshnessTest();
  appFilterModeTest();
}
