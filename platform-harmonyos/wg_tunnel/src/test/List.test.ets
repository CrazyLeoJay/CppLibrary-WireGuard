import singleFlightLoopTest from './SingleFlightLoop.test';
import vpnRunStatusTextTest from './VpnRunStatusText.test';
import vpnEventFreshnessTest from './VpnEventFreshness.test';
import appFilterModeTest from './AppFilterMode.test';
import routeSkipPolicyTest from './RouteSkipPolicy.test';
import wgConfRulesTest from './WGConfRules.test';
import confCorpusTest from './ConfCorpus.test';

export default function testsuite() {
  singleFlightLoopTest();
  vpnRunStatusTextTest();
  vpnEventFreshnessTest();
  appFilterModeTest();
  routeSkipPolicyTest();
  wgConfRulesTest();
  confCorpusTest();
}
