import singleFlightLoopTest from './SingleFlightLoop.test';
import vpnRunStatusTextTest from './VpnRunStatusText.test';
import vpnEventFreshnessTest from './VpnEventFreshness.test';
import appFilterModeTest from './AppFilterMode.test';
import routeSkipPolicyTest from './RouteSkipPolicy.test';
import listenPortPolicyTest from './ListenPortPolicy.test';
import wgConfRulesTest from './WGConfRules.test';
import confCorpusTest from './ConfCorpus.test';
import streamLogThrottleTest from './StreamLogThrottle.test';

export default function testsuite() {
  singleFlightLoopTest();
  vpnRunStatusTextTest();
  vpnEventFreshnessTest();
  appFilterModeTest();
  routeSkipPolicyTest();
  listenPortPolicyTest();
  wgConfRulesTest();
  confCorpusTest();
  streamLogThrottleTest();
}
