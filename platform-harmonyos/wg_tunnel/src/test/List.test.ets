import singleFlightLoopTest from './SingleFlightLoop.test';
import vpnRunStatusTextTest from './VpnRunStatusText.test';
import vpnEventFreshnessTest from './VpnEventFreshness.test';
import appFilterModeTest from './AppFilterMode.test';
import wgConfRulesTest from './WGConfRules.test';

export default function testsuite() {
  singleFlightLoopTest();
  vpnRunStatusTextTest();
  vpnEventFreshnessTest();
  appFilterModeTest();
  wgConfRulesTest();
}
