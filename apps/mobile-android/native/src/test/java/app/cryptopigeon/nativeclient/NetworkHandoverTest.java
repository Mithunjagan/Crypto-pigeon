package app.cryptopigeon.nativeclient;

import org.junit.Test;
import static org.junit.Assert.*;

public class NetworkHandoverTest {
    @Test public void switchingAndValidationRecoverWithoutStaleLoss(){
        NetworkHandover state=new NetworkHandover();
        assertTrue(state.available("wifi"));assertFalse(state.available("wifi"));
        assertTrue(state.validationChanged("wifi",true));assertFalse(state.validationChanged("wifi",true));
        assertTrue(state.available("mobile"));assertFalse(state.lost("wifi"));
        assertFalse(state.validationChanged("wifi",true));assertTrue(state.validationChanged("mobile",true));
        assertTrue(state.validationChanged("mobile",false));assertTrue(state.validationChanged("mobile",true));
        assertTrue(state.lost("mobile"));assertTrue(state.available("mobile"));
    }

    @Test public void recoveryWaitsForControlAndEnforcesNewnymCooldown(){
        assertEquals(8700,NetworkHandover.recoveryDelayMillis(true,1300));
        assertEquals(1,NetworkHandover.recoveryDelayMillis(true,9999));
        assertEquals(0,NetworkHandover.recoveryDelayMillis(true,10000));
        assertEquals(1000,NetworkHandover.recoveryDelayMillis(false,10000));
    }
}
