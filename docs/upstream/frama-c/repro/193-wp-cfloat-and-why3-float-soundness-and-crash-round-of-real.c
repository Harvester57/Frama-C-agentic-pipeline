/*@ lemma nan_through_real:
      \forall float x; \is_NaN(x) ==> \is_NaN((float)((real)x));
*/
/*@ lemma neg_zero_through_real:
      \forall float x, y;
        x == 0.0f && \sign(x) == \Negative &&
        y == 0.0f && \sign(y) == \Positive ==>
        \sign((float)((real)x)) != \sign((float)((real)y));
*/
