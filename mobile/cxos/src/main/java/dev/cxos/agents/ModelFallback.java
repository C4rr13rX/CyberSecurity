package dev.cxos.agents;
import java.util.*;
import java.util.regex.Pattern;

public final class ModelFallback {
 private static final Pattern DENIAL = Pattern.compile(
   "\\b(model_not_found|unsupported_model|model_not_supported|model_not_available|model_access_denied|invalid_model)\\b"+
   "|\\bmodel\\b.{0,120}\\b(not (?:supported|available|allowed|enabled|found|accessible)|does not exist|cannot be used|is unavailable|unsupported)\\b"+
   "|\\b(unsupported|unknown|unavailable) model\\b|\\b(?:no|do not have) access to (?:the |this )?model\\b");
 public static boolean unavailable(String error) {
  String s=error.toLowerCase(Locale.ROOT).replace('\n',' ');
  if(s.matches(".*(quota|billing|rate.limit|429|401|invalid.api.key|authentication|unauthorized|sign in|safety|policy|timeout|timed out|connection|network|context.length|reasoning.effort|unsupported.parameter|service unavailable|temporarily unavailable).*"))return false;
  return DENIAL.matcher(s).find();
 }
 public record Result(boolean ok,String text,boolean partial){}
 public interface Attempt { Result run(String model) throws Exception; }
 public interface Changed { void notify(String from,String to); }
 public static Result run(String selected,List<String> ranked,Attempt attempt,Changed change)throws Exception{
  LinkedHashSet<String> order=new LinkedHashSet<>();
  order.add(selected);order.addAll(ranked);
  Iterator<String> iter=order.iterator();
  for(int n=0;;n++){
   String current=iter.next();
   Result r=attempt.run(current);
   if(r.ok()||r.partial()||!unavailable(r.text()))return r;
   String next=iter.hasNext()&&n<2?new ArrayList<>(order).get(n+1):"";
   change.notify(current,next);
   if(next.isEmpty())return r;
  }
 }
}
