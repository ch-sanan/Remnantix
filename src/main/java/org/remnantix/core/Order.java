package org.remnantix.core;

/** Finds the values that do not fit into a rising series. */
public final class Order {

    private Order() {
    }

    /**
     * For each value how far it lies before (negative) or behind (positive) its place, 0 when it fits. The values that fit are the longest
     * series that never falls, so a few false ones among many true ones are recognised as the false ones.
     */
    public static double[] misplaced(double[] v) {
        int n = v.length;
        int[] last = new int[n];                               // index of the smallest end of a series of each length
        int[] before = new int[n];
        int length = 0;
        for (int i = 0; i < n; i++) {
            int low = 0;
            int high = length;
            while (low < high) {
                int mid = (low + high) >>> 1;
                if (v[last[mid]] <= v[i]) {
                    low = mid + 1;
                } else {
                    high = mid;
                }
            }
            before[i] = low > 0 ? last[low - 1] : -1;
            last[low] = i;
            length = Math.max(length, low + 1);
        }
        boolean[] fits = new boolean[n];
        for (int i = length > 0 ? last[length - 1] : -1; i >= 0; i = before[i]) {
            fits[i] = true;
        }
        double[] out = new double[n];
        double earlier = Double.NEGATIVE_INFINITY;
        for (int i = 0; i < n; i++) {
            if (fits[i]) {
                earlier = v[i];
            } else if (v[i] < earlier) {
                out[i] = v[i] - earlier;
            }
        }
        double later = Double.POSITIVE_INFINITY;
        for (int i = n - 1; i >= 0; i--) {
            if (fits[i]) {
                later = v[i];
            } else if (v[i] > later) {
                out[i] = v[i] - later;
            }
        }
        return out;
    }

}
