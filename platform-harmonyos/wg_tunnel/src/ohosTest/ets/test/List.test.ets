import abilityTest from './Ability.test';
import confRoundTripTest from './ConfRoundTrip.test';
import deviceConnectivityTest from './DeviceConnectivity.test';
import netProbeTest from './NetProbe.test';

export default function testsuite() {
  abilityTest();
  confRoundTripTest();
  deviceConnectivityTest();
  netProbeTest();
}
