import abilityTest from './Ability.test';
import confRoundTripTest from './ConfRoundTrip.test';
import deviceConnectivityTest from './DeviceConnectivity.test';

export default function testsuite() {
  abilityTest();
  confRoundTripTest();
  deviceConnectivityTest();
}
