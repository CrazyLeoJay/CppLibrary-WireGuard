import localUnitTest from './LocalUnit.test';
import reviewAskPolicyTest from './ReviewAskPolicy.test';

export default function testsuite() {
  localUnitTest();
  reviewAskPolicyTest();
}