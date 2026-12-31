import dev.cxos.agents.ModelFallback;
import dev.cxos.agents.ModelFallback.Result;
import java.util.*;
public class FallbackTest {
 public static void main(String[] args)throws Exception{
  List<String> attempts=new ArrayList<>(),changes=new ArrayList<>();
  var result=ModelFallback.run("a",List.of("a","b","c"),m->{
    attempts.add(m);
    return m.equals("a")?new Result(false,"The 'a' model is not supported when using Codex with a ChatGPT account.",false):new Result(true,"ok",false);
   },(from,to)->changes.add(from+to));
  assert result.ok()&&attempts.equals(List.of("a","b"))&&changes.equals(List.of("ab"));
  for(String err:List.of("model_not_found","unsupported_model","model x not available in this CLI","unknown model","model_not_supported"))
   assert ModelFallback.unavailable(err):err;
  for(String err:List.of("model_not_found 401","model_not_found quota","model_not_found billing","model_not_found network","model_not_found timed out",
    "model_not_found 429","unsupported_model safety policy","bad API key","unknown error","Model service unavailable","model reasoning effort not supported","unsupported parameter"))
   assert !ModelFallback.unavailable(err):err;
  result=ModelFallback.run("a",List.of("b"),m->new Result(false,"unsupported_model",true),(a,b)->{throw new AssertionError();});
  assert result.partial();
  attempts.clear();
  result=ModelFallback.run("a",List.of("a","b","b","c","d"),m->{attempts.add(m);return new Result(false,"model_not_found",false);},(a,b)->{});
  assert !result.ok()&&attempts.equals(List.of("a","b","c"));
  System.out.println("Passed denial, exclusions, partial replies, ordering, deduplication and retry limit");
 }
}
